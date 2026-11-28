"""R7 path-sensitive checking using the existing Core1 specialization and ownership pipeline."""
from dataclasses import dataclass, field

import allocation_frontend
import slice_frontend
import slice_semantic as slices
import task_semantic as tasks
from system_contracts import Contracts, reject
from system_frontend import FORMS, WIDTH, inspect
from system_memory import Resource, SystemOperations
from system_wire import SystemPolicy

HOST_SOURCES=(*tasks.HOST_SOURCES,"system_frontend.py","system_semantic.py","system_contracts.py",
              "system_memory.py","system_wire.py")
CAP_EFFECT={"memory":"raw-pointers","ffi":"abi-c","syscall":"syscalls-linux-x64","mmio":"mmio",
            "dma":"dma","interrupt":"interrupts","link":"linker-layout"}
SYSCALLS={"open":(15,3),"read":(16,3),"write":(17,3),"close":(18,1),"getpid":(19,0),
          "exit":(20,1),"getppid":(41,0),"mmap":(13,1),"munmap":(14,1),"tmp":(46,0),"seek":(45,1)}
IRQ_SCALARS={"const","eq","add","copy"}
OWNED={"region","fd","driver","mmio","dma","irq"}


@dataclass
class Frame(tasks.Frame):
    system: dict = field(default_factory=dict)
    results_sys: dict = field(default_factory=dict)
    tests_sys: dict = field(default_factory=dict)


@dataclass
class SysResult:
    kind: str = "U32"
    length: object = None
    mode: str = ""
    consumed: bool = False
    failed: bool = False


class SystemProgram(tasks.TaskProgram):
    read_structure=staticmethod(inspect)
    dialect="system"

    def __init__(self,model,image):
        inspect(model)
        self.contracts=Contracts(model)
        self.system_policy=SystemPolicy(image)
        self.additional_roots=sorted(set(self.contracts.handlers)|{e["function"] for e in self.contracts.exports.values()})
        super().__init__(model,image)

    @staticmethod
    def extended_function(fn):
        return ("unsafe" in fn or "interrupt" in fn or any(op["op"] in FORMS or op["op"]=="unsafe"
                for op in fn["ops"]) or tasks.TaskProgram.extended_function(fn))

    def checker(self,*args):
        return Function(self,*args)


class Function(SystemOperations,tasks.TaskFunction):
    frame_type=Frame

    def __init__(self,*args):
        super().__init__(*args)
        self.fn=self.p.functions[self.qid]
        self.irq="interrupt" in self.fn
        self.effects=set(self.fn.get("unsafe",{}).get("effects",[]))
        self.inside=False
        self.guards={}

    def authority(self,e,d):
        self.p.contracts.require("unsafe",d)
        if e=="driver":
            if not self.p.features.intersection(("mmio","dma","interrupts")):
                reject("MissingCapability",d,"driver resource requires mmio, dma or interrupts")
        else:
            self.p.contracts.require(CAP_EFFECT[e],d)
        if not self.p.system_policy.allows(e,declared=e in self.effects,interrupt=self.irq):
            reject("InterruptEffectViolation" if self.irq else "UnsafeContextRequired",
                   dict(d,effect=e),"operation requires a matching explicit unsafe effect")

    def ensure_exit(self,s,d):
        for key,r in s.system.items():
            if r.kind in OWNED and r.live:
                reject("LiveSystemResource",dict(d,resource=key),"system owner must discharge its resource on this return edge")
        for key,r in s.results_sys.items():
            if r.kind in OWNED and not r.consumed and not r.failed:
                reject("UnclaimedSystemResult",dict(d,resource=key),"a successful syscall could leave an owning result")
        super().ensure_exit(s,d)

    def scalar(self,s,key,d):
        if key in s.system or key in s.results_sys:
            reject("SystemCapabilityEscape",dict(d,resource=key),"a raw pointer, syscall result or device resource is not a scalar")
        return super().scalar(s,key,d)

    def expanded(self,ops,effects,inside):
        for op in ops:
            if op["op"]=="unsafe":
                self.p.contracts.require("unsafe",{"definition":self.qid,"operation":op["id"]})
                if self.irq and op["effects"]:
                    reject("InterruptEffectViolation",{"resource":self.qid,"operation":op["id"]},"event handlers support bounded scalar operations")
                if "unsafe" in self.fn and not set(op["effects"])<=set(self.fn["unsafe"]["effects"]):
                    reject("EffectContractMismatch",{"resource":self.qid},"block exceeds declared unsafe function effects")
                # The block itself declares an SSA name so a duplicate still fails.
                yield {"op":"system.scope","id":op["id"],"_effects":effects,"_inside":inside}
                yield from self.expanded(op["ops"],set(op["effects"]),True)
            else:
                yield {**op,"_effects":effects,"_inside":inside}

    def check_block(self,body,s,path):
        copy={**body,"ops":list(self.expanded(body["ops"],self.effects,self.inside))}
        if isinstance(body["ret"],dict):
            test=body["ret"]["if"]
            # SysResult predicates are checked when the branch is actually
            # entered, after this block has evaluated all preceding SSA nodes.
            for side in ("then","else"):
                self.guards[tuple(path+[side])]=(test,side=="then")
        guard=self.guards.get(tuple(path))
        if guard and guard[0] in s.tests_sys:
            s.results_sys[s.tests_sys[guard[0]]].failed=not guard[1]
        return super().check_block(copy,s,path)

    def operation(self,op,s,d):
        old=self.effects,self.inside
        self.effects,self.inside=op.pop("_effects",self.effects),op.pop("_inside",self.inside)
        try:
            return self.checked_operation(op,s,d)
        finally:
            self.effects,self.inside=old

    def checked_operation(self,op,s,d):
        tag=op["op"]
        if tag=="system.scope":
            return False
        if self.irq and tag not in IRQ_SCALARS:
            reject("InterruptEffectViolation",dict(d,resource=self.qid),"test interrupt handlers accept only bounded scalar operations")
        if tag not in FORMS:
            if tag in allocation_frontend.ALLOCATION_OPS:
                self.p.contracts.require("allocation",d)
            elif tag in slice_frontend.MEMORY_OPS-{"eq"}:
                self.p.contracts.require("slices",d)
            if tag=="call":
                callee=self.p.functions.get(op["function"],{})
                if "interrupt" in callee:
                    reject("InterruptCallViolation",dict(d,resource=op["function"]),"ordinary calls cannot enter an interrupt handler")
                if "unsafe" in callee:
                    if not self.inside:
                        reject("UnsafeCallRequiresBlock",dict(d,resource=op["function"]),"unsafe calls require explicit acknowledgement at the call site")
                    for e in callee["unsafe"]["effects"]:
                        self.authority(e,d)
            return super().operation(op,s,d)
        prefix=tag.partition(".")[0]
        op["sourceOperation"]=tag
        if prefix=="layout":
            self.p.contracts.require("abi-c",d)
            value=self.p.contracts.layout_value(op,d)
            s.values[op["id"]]=("U32",value)
            op.update(op="const",type="U32",value=value)
            return True
        if tag in ("ptr.isNull","sys.ok","sys.errno","sys.status","sys.value"):
            self.p.contracts.require("raw-pointers" if prefix=="ptr" else "syscalls-linux-x64",d)
        else:
            e={"mem":"memory","ptr":"memory","addr":"memory","irq":"interrupt","sys":"syscall"}.get(prefix,prefix)
            self.authority(e,d)
            op["effect"]=e
        if prefix in ("mem","ptr","addr"):
            self.memory_operation(op,s,d)
        elif prefix=="ffi":
            self.foreign(op,s,d)
        elif prefix=="sys":
            self.syscall(op,s,d)
        else:
            self.device_operation(op,s,d)
        key=op["id"]
        if key in s.system:
            r=s.system[key]
            op["systemType"]={k:v for k,v in {"kind":r.kind,"space":r.space,"origin":r.origin,
                                             "mode":r.mode,"element":r.element,"extent":r.length}.items() if v not in ("",None)}
        if isinstance(op.get("args"),list):
            op["args"]=[s.aliases.get(v,v) for v in op["args"]]
        return True

    def foreign(self,op,s,d):
        symbol=op["symbol"]
        dec=self.p.contracts.imports.get(symbol)
        if not dec:
            reject("UnresolvedSymbol",dict(d,resource=symbol),"foreign symbol was not declared by the project")
        if len(op["args"])!=len(dec["params"]):
            reject("AbiSignatureMismatch",dict(d,resource=symbol),"call does not match the declared argument count")
        for e in dec["effects"]:
            self.authority(e,d)
        for arg,t in zip(op["args"],dec["params"]):
            if not isinstance(arg,str):
                reject("AbiSignatureMismatch",d,"FFI arguments require typed SSA values")
            if isinstance(t,str):
                if self.scalar(s,arg,d)[0]!=t:
                    reject("AbiSignatureMismatch",dict(d,resource=arg),"scalar differs from the ABI signature")
            elif "ptr" in t:
                w=WIDTH[t["ptr"]]
                self.pointer(s,arg,d,width=w,align=w,size=w,mut=t["mode"]=="mut")
            else:
                l=self.p.contracts.layouts[t["layout"]]
                self.pointer(s,arg,d,align=l["align"],size=l["size"])
        result=dec["result"]
        if isinstance(result,dict):
            width=WIDTH[result["span"]]
            s.system[op["id"]]=Resource("region",length=width*result["count"],alignment=width,space="external",mode="read")
            op.update(op="sys.ffi",type="U32",check=True)
        else:
            op.update(op="sys.ffi",type=result,check=True)
            s.values[op["id"]]=(result,None)

    def syscall(self,op,s,d):
        tag,k=op["op"],op["id"]
        if tag!="sys.call":
            src=op["source"]
            r=s.results_sys.get(src)
            if r is None:
                reject("InvalidSysResult",dict(d,resource=src),"projection requires a typed Linux syscall result")
            field=tag.split(".")[1]
            ty="U8" if field=="ok" else "U32"
            if field=="value" and r.failed:
                reject("InvalidSysResult",dict(d,resource=src),"a failed result has no success payload")
            if field=="value" and r.kind in OWNED:
                if r.consumed:
                    reject("SystemResultAlreadyTaken",dict(d,resource=src),"resource result permits one owner")
                r.consumed=True
                s.system[k]=Resource(r.kind,length=r.length,mode=r.mode,mapped=r.kind=="region",alignment=4096 if r.kind=="region" else 1)
            else:
                s.values[k]=(ty,None)
                if field=="ok": s.tests_sys[k]=src
            op.update(op="sys.project",field=field,type=ty)
            return
        name,args=op["name"],op["args"]
        if name not in SYSCALLS:
            reject("UnknownSyscall",dict(d,resource=name),"unavailable Linux x86-64 operation")
        code,count=SYSCALLS[name]
        if len(args)!=count:
            reject("SyscallSignatureMismatch",dict(d,resource=name),"wrong syscall argument count")
        r=SysResult()
        if name in ("open","read","write"):
            src,n=args[:2] if name=="open" else args[1:]
            size=self.word(s,n,d,"U32")
            self.pointer(s,src,d,width=1,size=size,mut=name=="read")
        if name=="open":
            if args[2] not in (1,2):
                reject("SyscallSignatureMismatch",d,"file access mode requires literal read or exclusive-create")
            r.kind,r.mode="fd","read" if args[2]==1 else "write"
        elif name=="tmp":
            r.kind,r.mode="fd","rw"
        elif name in ("read","write","seek","close"):
            fd=args[0]
            if not (name=="write" and fd in (1,2)):
                f=self.resource(s,fd,("fd",),d)
                if (name=="read" and f.mode=="write") or (name=="write" and f.mode=="read"):
                    reject("SyscallPermission",dict(d,resource=fd),"descriptor mode excludes the requested access")
                if name=="close": f.live=False
        elif name=="mmap":
            r.kind,r.length,r.mode="region",self.word(s,args[0],d,"U32"),"mut"
        elif name=="munmap":
            region=self.resource(s,args[0],("region",),d)
            if not region.mapped:
                reject("WrongProvider",d,"munmap requires a live mapping from this platform")
            region.live=False
        elif name=="exit":
            self.word(s,args[0],d,"U8")
            self.ensure_exit(s,d)
        s.results_sys[k]=r
        self.native(op,code,args,check=False,captureResult=True,systemType={"kind":"SysResult","ok":r.kind,"error":"LinuxError"})


def analyze(model,image,budget):
    p=SystemProgram(model,image)
    # Use the same initialized program for the R3 monomorphization registry
    # and all external/interrupt roots. All declared bodies are checked first.
    plan=slices.analyze(model,image,budget,lambda unused_model,unused_image:p)
    layouts={t["id"]:t for t in plan["types"]}
    for f in plan["functions"]:
        for t in f.pop("transportTypes",[]):
            layouts.setdefault(t["id"],t)
    plan.update(format="AURA.Core1.SystemSIR/1",types=[layouts[q] for q in sorted(layouts)],system=p.contracts.plan())
    return plan
