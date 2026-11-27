"""Linux transport for the native Core0 SIR → OIR → MIR → assembly boundary."""
from contextlib import ExitStack
import ctypes
from _ctypes import dlclose
import fcntl
import json
import os
from pathlib import Path
from time import perf_counter_ns

from w1.wire import Failure, Where, bound_tokens, cj1
from w2.artifact import SemanticResult
from w3.wire import OperationalResult, Problem, oir_hash, DEFAULT_BUDGET as OIR_BUDGET
from w4.wire import MachineResult, mir_hash, MAX_BYTES, DEFAULT_BUDGET as MIR_BUDGET
from native.semantic.api import sha
from native.semantic.transport import WireArena
from . import abi

ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).resolve().parent
RELEASE=ROOT/"evidence/bootstrap/w8.7"
CODES={v:k for k,v in abi.ERROR.items()}


def payload(handle):
    data=handle.export_result()
    if len(data)>MAX_BYTES:
        raise Problem("ResourceLimit","backend input byte limit")
    bound_tokens(data,Where(revision=handle.revision))
    return handle.model()


class BackendArena(WireArena):
    hash_domains=("oir","mir")

    def store(self,value,ctx=None):
        if type(value) is int and value<0:
            if value < -0xffffffff:
                if value < -(1<<63):
                    raise Problem("InvalidMachineOperand","signed machine integer")
                return self.node(abi.WIDE,self.string(str(value)))
            return self.node(abi.NEGATIVE,-value)
        if type(value) is int and value>0xffffffff:
            if value >= 1<<64:
                raise Problem("InvalidMachineOperand","unsigned machine integer")
            return self.node(abi.WIDE,self.string(str(value)))
        return super().store(value,ctx)

    def read(self,h,cache=None,depth=0):
        if 0<h<self.mem[abi.dom.NEXT] and depth<=128:
            p=abi.dom.HBASE+4*h
            if self.mem[p]==abi.NEGATIVE:
                return -self.mem[p+1]
            if self.mem[p]==abi.WIDE:
                return int(super().read(self.mem[p+1],cache,depth+1))
        return super().read(h,cache,depth)


class Backend:
    def __init__(self,*,implementation_dir=None,stats=None,budget=None):
        if budget is not None and (type(budget) is not int or not 0<budget<=0xffffffff):
            raise Problem("ResourceLimit","positive backend work budget")
        self.budget=budget
        directory=Path(implementation_dir) if implementation_dir else RELEASE
        source=directory if implementation_dir else SOURCE
        raw=(directory/"component.json").read_bytes()
        meta=json.loads(raw)
        if not implementation_dir:
            register=json.loads((ROOT/"manifests/native-backend.json").read_bytes())
            if meta["partial"] or sha(raw)!=register["componentManifestSHA256"]:
                raise Problem("InvalidEvidence","registered native backend")
        image=(directory/"backend.so").read_bytes()
        table=(source/"literals.json").read_bytes()
        if (meta["format"]!="AURA.NativeBackend/1" or sha(image)!=meta["image"] or
                sha(table)!=meta["tables"] or sha((source/"backend.cj1").read_bytes())!=meta["source"]):
            raise Problem("InvalidEvidence","native backend component identity")
        self.literals=json.loads(table)
        self.symbols=meta["symbols"]
        self.stats=stats if stats is not None else {}
        self.stats["image"]=meta["image"]
        self.resources=ExitStack()
        try:
            fd=os.memfd_create("AURA-backend",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|getattr(os,"MFD_EXEC",0))
            self.resources.callback(os.close,fd)
            with os.fdopen(os.dup(fd),"wb") as stream:
                stream.write(image)
            os.fchmod(fd,0o500)
            fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE)
            self.lib=ctypes.CDLL(f"/proc/self/fd/{fd}")
            self.resources.callback(dlclose,self.lib._handle)
            self.reset()
        except BaseException:
            self.resources.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self,*unused):
        self.resources.close()

    def reset(self,default=MIR_BUDGET):
        self.arena=BackendArena(self.literals,self.budget or default)

    def call(self,name,*args):
        entry=getattr(self.lib,self.symbols[name])
        entry.argtypes=[ctypes.POINTER(ctypes.c_uint32),*([ctypes.c_uint32]*len(args))]
        entry.restype=ctypes.c_uint32
        mem=self.arena.mem
        value=entry(mem,*args)
        code=mem[abi.dom.FAULT]
        if code:
            note=mem[abi.dom.FAULT_RULE]
            raise Problem(CODES.get(code,"InvalidEvidence"),self.arena.read(note) if note else name)
        return value

    def timed(self,name,action,*args):
        start=perf_counter_ns()
        try:
            return action(*args)
        finally:
            self.stats[name+"Ns"]=self.stats.get(name+"Ns",0)+perf_counter_ns()-start

    def seal(self,stage,source,artifact):
        name="oirHash" if stage=="o" else "mirHash"
        stated=self.call("jGet",artifact,self.arena.string(name))
        digest=self.call("b"+stage+"Hash",artifact)
        before=self.arena.read(digest)
        if not stated or before!=self.arena.read(stated):
            raise Problem("Integrity","native digest of submitted artifact","/"+name)
        code=self.call("b"+stage+"Validate",source,artifact)
        if code:
            raise Problem(CODES.get(code,"InvalidEvidence"),stage+" structure")
        if before!=self.arena.read(self.call("b"+stage+"Hash",artifact)):
            raise Problem("Integrity","validator modified submitted artifact","/"+name)

    def export(self,handle,revision):
        self.arena.materialize()
        obj=self.arena.read(handle)
        data=cj1.wire(obj)
        if len(data)>MAX_BYTES:
            raise Problem("ResourceLimit","backend output byte limit")
        bound_tokens(data,Where(revision=revision))
        return obj,data

    def oir(self,sir):
        if not isinstance(sir,SemanticResult):
            raise Problem("InvalidEvidence","accepted SemanticResult required")
        self.reset(OIR_BUDGET)
        model=payload(sir)
        from w2.artifact import sir_hash
        if ((model["revision"],model["root"],model["sirHash"])!=(sir.revision,sir.root,sir.sir_hash)
                or sir_hash(model)!=sir.sir_hash):
            raise Problem("SnapshotMismatch","SIR handle identity")
        h=self.arena.store(model)
        o=self.timed("oir",self.call,"boBuild",h)
        m,raw=self.export(o,sir.revision)
        self.reset(OIR_BUDGET)
        self.timed("oirValidation",self.seal,"o",self.arena.store(model),self.arena.store(m))
        if (m["revision"],m["root"],m["sirHash"])!=(sir.revision,sir.root,sir.sir_hash):
            raise Problem("SnapshotMismatch","native OIR origin")
        return OperationalResult(sir.revision,sir.root,sir.sir_hash,m["oirHash"],raw)

    def mir(self,oir):
        if not isinstance(oir,OperationalResult):
            raise Problem("InvalidEvidence","accepted OperationalResult required")
        self.reset()
        model=payload(oir)
        if ((model["revision"],model["root"],model["oirHash"])!=(oir.revision,oir.root,oir.oir_hash)
                or oir_hash(model)!=oir.oir_hash):
            raise Problem("SnapshotMismatch","OIR handle identity")
        h=self.arena.store(model)
        plans=self.timed("allocation",self.call,"bmAllocate",h)
        m=self.timed("mir",self.call,"bmBuildPlans",h,plans)
        obj,raw=self.export(m,oir.revision)
        self.reset()
        self.timed("mirValidation",self.seal,"m",self.arena.store(model),self.arena.store(obj))
        if (obj["revision"],obj["root"],obj["oirHash"])!=(oir.revision,oir.root,oir.oir_hash):
            raise Problem("SnapshotMismatch","native MIR origin")
        return MachineResult(oir.revision,oir.root,oir.oir_hash,obj["mirHash"],raw)

    def assembly(self,mir):
        if not isinstance(mir,MachineResult):
            raise Problem("InvalidEvidence","accepted MachineResult required")
        self.reset()
        model=payload(mir)
        if (mir_hash(model)!=mir.mir_hash or
                (model["revision"],model["root"],model["mirHash"],model["oirHash"])!=
                (mir.revision,mir.root,mir.mir_hash,mir.oir_hash)):
            raise Problem("SnapshotMismatch","MIR handle identity")
        h=self.arena.store(model)
        chunks=self.timed("assembly",self.call,"baEmit",h)
        return "".join(self.arena.read(chunks))

    def validate(self,stage,source,candidate):
        try:
            kind={"oir":SemanticResult,"mir":OperationalResult}[stage]
            if not isinstance(source,kind):
                raise Problem("InvalidEvidence","pinned input for detached validation")
            self.reset(OIR_BUDGET if stage=="oir" else MIR_BUDGET)
            model=payload(source)
            if stage=="oir":
                from w2.artifact import sir_hash
                pin=source.sir_hash
                computed=sir_hash(model)
            else:
                pin=source.oir_hash
                computed=oir_hash(model)
            if computed!=pin or (source.revision,source.root)!=(model["revision"],model["root"]):
                raise Problem("SnapshotMismatch","detached input identity")
            if isinstance(candidate,bytes):
                if len(candidate)>MAX_BYTES:
                    raise Problem("ResourceLimit","bounded detached artifact")
                bound_tokens(candidate,Where(revision=source.revision))
                value=json.loads(candidate,object_pairs_hook=cj1.object_pairs)
                if cj1.wire(value)!=candidate:
                    raise Problem("Integrity","canonical submitted artifact")
            else:
                value=candidate
            self.seal(stage[0],self.arena.store(model),self.arena.store(value))
            return {"status":"Accepted","revision":source.revision,"root":source.root}
        except Failure as exc:
            if exc.item["code"]=="ResourceLimit":
                return Problem("ResourceLimit",exc.item["rule"]).report()
            return Problem("InvalidOIR" if stage=="oir" else "InvalidMIR",exc.item["rule"]).report()
        except Problem as exc:
            return exc.report()
        except (ValueError,KeyError,TypeError,RecursionError) as exc:
            return Problem("InvalidOIR" if stage=="oir" else "InvalidMIR",str(exc)).report()
