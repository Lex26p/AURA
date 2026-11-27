"""Select W2's implementation on one immutable structural result."""
from contextlib import ExitStack
from _ctypes import dlclose
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
from time import perf_counter_ns

from w1.frontend import Result
from w1.wire import Failure, Where, cj1, LIMIT, bound_tokens
from w2.artifact import DEFAULT_BUDGET, SemanticResult
from . import abi as a
from .transport import WireArena

ROOT=Path(__file__).resolve().parents[2]
SOURCE=Path(__file__).resolve().parent
EVIDENCE=ROOT/"evidence/bootstrap/w8.6"
TYPES=("tLayouts","tDeclarations","typeStatics","typeIndices","typeGraph","typeControlFlow",
       "typeOrder","typeExternal","typeFunctions")
DIAGNOSTICS={v:k for k,v in a.ERROR.items()}


def sha(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


class Session:
    def __init__(self,budget=DEFAULT_BUDGET,implementation_dir=None,stats=None):
        if type(budget) is not int or not 0<budget<=0xffffffff:
            raise Failure("ResourceLimit","type",Where(),"positive U32 semantic work budget")
        folder=Path(implementation_dir) if implementation_dir else EVIDENCE
        src=folder if implementation_dir else SOURCE
        receipt=(folder/"component.json").read_bytes()
        meta=json.loads(receipt)
        if not implementation_dir:
            registered=json.loads((ROOT/"manifests/native-semantic.json").read_bytes())
            if sha(receipt)!=registered["componentManifestSHA256"]:
                raise Failure("InvalidEvidence","semantic",Where(),"registered component receipt")
        b=(folder/"semantic.so").read_bytes()
        literals=(src/"literals.json").read_bytes()
        if (meta["partial"] or meta["format"]!="AURA.NativeSemantic/1" or
            (sha(b),sha(literals),sha((src/"semantic.cj1").read_bytes())) !=
            (meta["image"],meta["tables"],meta["source"])):
            raise Failure("InvalidEvidence","semantic",Where(),"semantic component and source identity")
        self.arena=WireArena(json.loads(literals),budget)
        self.stats={} if stats is None else stats
        self.stats["image"]=meta["image"]
        self.resources=ExitStack()
        try:
            fd=os.memfd_create("AURA-semantic",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING|getattr(os,"MFD_EXEC",0))
            self.resources.callback(os.close,fd)
            with os.fdopen(os.dup(fd),"wb") as stream:
                stream.write(b)
            os.fchmod(fd,0o500)
            fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE)
            self.lib=ctypes.CDLL(f"/proc/self/fd/{fd}")
            self.resources.callback(dlclose,self.lib._handle)
            self.symbols=meta["symbols"]
        except BaseException:
            self.resources.close()
            raise

    def __enter__(self): return self
    def __exit__(self,*unused): self.resources.close()
    def capture(self,model):
        if self.arena.mem[a.ROOT]:
            raise Failure("SnapshotMismatch","type",Where(),"structural input already pinned")
        self.arena.capture(model)
        self.structural_hash=sha(cj1.wire(model))

    def call(self,name,stage):
        fn=getattr(self.lib,self.symbols[name])
        fn.argtypes=[ctypes.POINTER(ctypes.c_uint32)]
        fn.restype=ctypes.c_uint32
        mem=self.arena.mem
        result=fn(mem)
        code=mem[a.FAULT] or result
        if code:
            reason=DIAGNOSTICS.get(code)
            if not reason: raise RuntimeError(f"unexpected native status {name}/{code}")
            ctx=self.arena.locations.get(mem[a.BLAME],Where(self.arena.identity[0]))
            if stage in ("type","effects") and mem[a.EFFECT_BOUND_BLOCK]:
                owner=self.arena.locations[mem[a.EFFECT_FUNCTION]]
                ctx=owner.at("blocks",self.arena.read(mem[a.EFFECT_BOUND_BLOCK]),node=ctx.node)
            def detail(slot):
                return self.arena.read(mem[slot]) if mem[slot] else None
            public_stage="type" if stage in ("memory","effects") else stage
            raise Failure(reason,public_stage,ctx,detail(a.FAULT_RULE) or "Core0 "+name,
                          detail(a.FAULT_EXPECTED),detail(a.FAULT_ACTUAL))

    def phase(self,stage,names):
        start=perf_counter_ns()
        try:
            for name in names:
                self.call(name,stage)
        finally:
            self.stats[stage+"Ns"]=self.stats.get(stage+"Ns",0)+perf_counter_ns()-start

    def analyze(self,front):
        if not isinstance(front,Result):
            raise Failure("SnapshotMismatch","type",Where(),"immutable structural handoff required")
        if not self.arena.mem[a.ROOT]:
            model=front.model()
            if model.get("status")!="StructurallyValid":
                raise Failure("SnapshotMismatch","type",Where(front.revision),"structural status")
            self.capture(model)
        if (self.arena.identity != (front.revision,front.root,front.project)
                or self.structural_hash!=sha(front.export_result())):
            raise Failure("SnapshotMismatch","type",Where(front.revision),"W1 handle identity")
        self.phase("type",("sInventory",*TYPES))
        self.phase("memory",("memoryAnalyze",))
        self.phase("effects",("effectsAnalyze",))
        start=perf_counter_ns()
        self.arena.materialize()
        self.stats["evidenceWireNs"]=perf_counter_ns()-start

    def check(self,candidate):
        self.arena.mem[a.CANDIDATE]=candidate
        self.phase("validation",("semValidate","svFunctions","svCertificates"))
        self.arena.materialize()
        self.phase("validation",("semCheckSeal",))

    def result(self,front):
        self.analyze(front)
        start=perf_counter_ns()
        self.call("semBuild","builder")
        self.arena.materialize()
        output=self.arena.mem[a.OUTPUT]
        self.stats["builderNs"]=perf_counter_ns()-start
        self.check(output)
        value=self.arena.read(output)
        raw=cj1.wire(value)
        ctx=Where(revision=front.revision)
        if len(raw)>LIMIT["maxClosureBytes"]:
            raise Failure("ResourceLimit","type",ctx,"SIR output exceeds closure budget")
        bound_tokens(raw,ctx)
        return SemanticResult(front.revision,front.root,value["sirHash"],raw)


def observe(action):
    try:
        result=action()
        m=result.model()
        return result,None,{"status":"Accepted","bytes":sha(result.export_result()),"sirHash":result.sir_hash,
                           "signatures":sha(cj1.wire([f["signature"] for f in m["functions"]])),
                           "types":sha(cj1.wire(m["types"])),"memory":sha(cj1.wire([f["memory"] for f in m["functions"]])),
                           "effects":sha(cj1.wire([f["effects"] for f in m["functions"]]))}
    except Failure as error:
        report=error.report()
        if error.item["code"]=="ResourceLimit": report["status"]="Unknown"
        return None,error,report


def compile_result(front,*,mode="bootstrap",budget=DEFAULT_BUDGET,implementation_dir=None,stats=None,session=None):
    from w2 import semantic
    stats={} if stats is None else stats
    if mode=="bootstrap": return semantic.compile_result(front,budget=budget)
    if mode not in ("native","compare"): raise ValueError("unknown semantic provider")
    def run():
        if session is not None: return session.result(front)
        with Session(budget,implementation_dir,stats) as s: return s.result(front)
    if mode=="native": return run()
    primary,err,base=observe(lambda:semantic.compile_result(front,budget=budget))
    try:
        other,fault,comparison=observe(run)
    except (OSError,RuntimeError) as unavailable:
        other,fault=None,None
        comparison={"status":"Unknown","code":type(unavailable).__name__,"detail":str(unavailable)}
    if primary and other: same=primary.export_result()==other.export_result()
    elif err and fault:
        same=err.item==fault.item and base["status"]==comparison["status"]
    else: same=False
    stats["comparison"]={"match":same,"bootstrap":base,"native":comparison}
    if err and fault:
        stats["comparison"]["diagnosticLocationEqual"]=all(
            err.item[k]==fault.item[k] for k in ("code","revision","module","definition","node","field"))
    if err: raise err
    return primary


def validate(front,candidate,*,budget=DEFAULT_BUDGET,implementation_dir=None):
    try:
        with Session(budget,implementation_dir) as s:
            s.analyze(front)
            if isinstance(candidate,SemanticResult): candidate=candidate.export_result()
            if isinstance(candidate,bytes):
                data=candidate
                if len(data)>LIMIT["maxClosureBytes"]:
                    raise Failure("ResourceLimit","validation",Where(front.revision),"SIR byte budget")
                bound_tokens(data,Where(front.revision))
                candidate=json.loads(data,object_pairs_hook=cj1.object_pairs)
                if cj1.wire(candidate)!=data: raise ValueError("canonical SIR/1 encoding")
            h=s.arena.store(candidate)
            s.check(h)
            return {"status":"Accepted","revision":front.revision,"root":front.root,"sirHash":candidate["sirHash"]}
    except Failure as error:
        result=error.report()
        if error.item["code"]=="ResourceLimit": result["status"]="Unknown"
        return result
    except (ValueError,TypeError,RecursionError) as error:
        return Failure("InvalidSIR","validation",Where(front.revision),"submitted SIR/1",actual=str(error)).report()
