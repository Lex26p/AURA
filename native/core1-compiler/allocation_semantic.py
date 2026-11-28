"""Check linear buffer ownership and prepare a typed, path-sensitive allocation SIR."""
from copy import deepcopy
from dataclasses import dataclass, field

from alloc_wire import Ownership, reject
from allocation_frontend import ALLOCATION_OPS, VARIANTS, inspect, is_buffer
from generic_semantic import SCALARS, variable
import slice_semantic as slices
import wire

HOST_SOURCES = (*slices.HOST_SOURCES,"alloc_wire.py","allocation_frontend.py","allocation_semantic.py")


def buffer_type(typ):
    return isinstance(typ,tuple) and typ[0]=="buf"


def external_type(typ):
    if buffer_type(typ):
        return {"buf":slices.exported(typ[1]),"region":typ[2],"mode":typ[3]}
    return slices.exported(typ)


@dataclass
class Owner:
    element: object
    provider: object
    region: str
    state: str


@dataclass
class Provider:
    kind: str
    closed: bool = False


@dataclass
class Frame(slices.Frame):
    providers: dict = field(default_factory=dict)
    buffers: dict = field(default_factory=dict)
    results: dict = field(default_factory=dict)
    tokens: set = field(default_factory=set)


class AllocationProgram(slices.MemoryProgram):
    read_structure = staticmethod(inspect)
    dialect = "allocation"

    def __init__(self,model,image):
        self.ownership = Ownership(image)
        super().__init__(model,image)

    @staticmethod
    def extended_function(f):
        return (slices.MemoryProgram.extended_function(f) or is_buffer(f["result"])
                or any(is_buffer(p["type"]) for p in f["params"])
                or any(op["op"] in ALLOCATION_OPS for op in f["ops"]))

    def checker(self,*args):
        return AllocationFunction(self,*args)

    def term(self,raw,scope,unit=False):
        if is_buffer(raw):
            reject("EscapingOwner",{"definition":scope[1],"region":raw["region"]},
                   "an owning buffer cannot be embedded in this value")
        return super().term(raw,scope,unit)

    def signature_type(self,raw,key):
        if not is_buffer(raw):
            return super().signature_type(raw,key)
        elem = self.term(raw["buf"],key)
        if elem not in SCALARS and not variable(elem):
            reject("ElementTypeMismatch",{"definition":key[1],"region":raw["region"]},
                   "Buf requires a supported scalar element")
        return ("buf",elem,raw["region"],raw["mode"])


class AllocationFunction(slices.CheckedFunction):
    frame_type = Frame
    export_type = staticmethod(external_type)

    def actual(self,typ):
        if buffer_type(typ):
            return ("buf",self.actual(typ[1]),typ[2],typ[3])
        return super().actual(typ)

    def run(self):
        if buffer_type(self.result):
            reject("EscapingOwner",{"definition":self.qid,"region":self.result[2]},
                   "a synchronous buffer parameter cannot be returned")
        return super().run()

    def bind_buffer(self,state,key,element,region,provider,status):
        state.buffers[key] = Owner(element,provider,region,status)
        # The very same R4 interval engine sees this owner and every subloan.
        # Bounds depend on initialized length, which can change at runtime.
        state.arrays[key] = slices.Loan(element,region,"mut",0,None,None)

    def bind_parameter(self,state,key,typ):
        if buffer_type(typ):
            self.bind_buffer(state,key,typ[1],typ[2],None,typ[3])
        else:
            super().bind_parameter(state,key,typ)

    def buf_access(self,state,source,action,detail,provider=None):
        if source not in state.buffers:
            reject("UnknownOwner",dict(detail,owner=source),"expected a buffer in this scope")
        buf = state.buffers[source]
        live = [k for k,loan in state.loans.items() if loan.region==buf.region and loan.state!="ended"]
        facts = dict(detail,owner=source,region=buf.region,provider=buf.provider)
        if live:
            facts["loan"] = live[0]
        if provider is not None:
            facts["requestedProvider"] = provider
        self.p.ownership.owner(action,buf.state,len(live),provider in (None,buf.provider),facts)
        return buf

    def argument(self,op,state,detail,form,arg):
        if not buffer_type(form):
            return super().argument(op,state,detail,form,arg)
        mutable = form[3]=="mut"
        buf = self.buf_access(state,arg,"exclusive" if mutable else "share",detail)
        # A callee may index any initialized element of the whole buffer.
        self.conflicts(state,state.arrays[arg],0,None,form[3],dict(detail,region=buf.region,loan=arg))
        op["memory"] = {"region":buf.region,"loan":arg,"formalRegion":form[2],
                        "mode":form[3],"effect":"synchronous-buf-call","release":"return"}
        return form[1],buf.element,dict(detail,region=buf.region,owner=arg)

    def scalar(self,state,key,detail):
        if key in state.buffers:
            buf=state.buffers[key]
            reject("EscapingOwner",dict(detail,owner=key,region=buf.region),
                   "Buf is linear and cannot be returned, copied or used as a scalar")
        if key in state.results:
            reject("UnhandledResult",dict(detail,source=key),"use a typed Result operation to observe an outcome")
        if key in state.providers or key in state.tokens:
            reject("ResourceTypeMismatch",dict(detail,source=key),"resource handles are distinct from scalars")
        return super().scalar(state,key,detail)

    def check_block(self,body,state,path):
        checked = super().check_block(body,state,path)
        if isinstance(checked["ret"],str):
            checked["cleanup"] = self.cleanup(state)
        return checked

    @staticmethod
    def cleanup(state):
        owners = [{"op":"buf.free","source":key,"provider":b.provider}
                  for key,b in reversed(state.buffers.items()) if b.state=="live"]
        providers = [{"op":"provider.close","source":key}
                     for key,p in reversed(state.providers.items()) if not p.closed]
        return owners+providers

    def handle_exit(self,target,state,detail):
        if type(target) is not int:
            return self.check_block(target,deepcopy(state),detail["path"])
        slices.scalar_literal(self.result,target,detail)
        self.ensure_exit(state,detail)
        key = "allocationError"
        n = 0
        while key in state.names:
            n+=1
            key = "allocationError"+str(n)
        return {"ops":[{"op":"const","id":key,"type":slices.exported(self.result),"value":target}],
                "ret":key,"cleanup":self.cleanup(state)}

    def failure_edge(self,op,state,detail,unknown):
        if "onBounds" not in op:
            return super().failure_edge(op,state,detail,unknown)
        branch = dict(detail,path=detail["path"]+[op["id"]+".Bounds"])
        op["onBounds"] = self.handle_exit(op["onBounds"],state,branch)

    def open_failure(self,op,state,detail):
        branch = deepcopy(state)
        branch.results[op["id"]] = "Unit"
        failure = dict(detail,path=detail["path"]+[op["id"]+".Error"])
        op["onError"] = self.handle_exit(op["onError"],branch,failure)

    def provider(self,state,key,detail,closing=False):
        if key not in state.providers:
            reject("UnknownProvider",dict(detail,provider=key),"expected a provider in this scope")
        p = state.providers[key]
        regions = {b.region for b in state.buffers.values() if b.provider==key and b.state=="live"}
        loans = [i for i,v in state.loans.items() if v.region in regions and v.state!="ended"]
        facts = dict(detail,provider=key,region=key)
        if loans:
            facts["loan"] = loans[0]
        self.p.ownership.provider(closing,p.closed,len(loans),len(regions),facts)
        return p

    def bind_result(self,op,state,element):
        state.results[op["id"]] = element
        op["resultType"] = {"sum":"allocation.Result","version":1,"ok":slices.exported(element)}

    def closed_match(self,payload,typ,arms,detail):
        # Validate the concrete match through the original Core1 sum producer.
        # Runtime tags have an independent, stable ABI order.
        ref={"sum":"allocation.Result","version":1}
        variants=[{"id":v,"payload":payload if v=="Ok" else "Unit"} for v in VARIANTS]
        decl={"id":ref["sum"],"version":1,"variants":variants}
        entry={"id":"check.entry","params":[],"result":"U8","ret":"z",
               "ops":[{"op":"const","id":"z","type":"U8","value":0}]}
        match={"id":"check.match","params":[{"id":"input","type":ref}],"result":typ,"ret":"v",
               "ops":[{"op":"match","id":"v","type":ref,"value":"input","result":typ,"arms":arms}]}
        verdict=wire.analyze(self.p.image,[decl],[entry,match],entry["id"])
        if verdict["status"]!="Accepted":
            reject(verdict["code"],detail,"closed-sums/1 rejected the allocation Result match")
        return [{"variant":v["id"],"sumTag":v["tag"],"runtimeTag":VARIANTS.index(v["id"])}
                for v in verdict["types"][0]["variants"]]

    def result_operation(self,op,state,detail):
        tag,src=op["op"],op["source"]
        if src not in state.results:
            reject("ResultTypeMismatch",dict(detail,source=src),"expected an allocation Result")
        payload=state.results[src]
        op["payloadType"]=slices.exported(payload)
        if tag=="result.is":
            typ="U8"
        elif tag=="result.value":
            typ=payload
            if typ=="Unit":
                reject("ResultTypeMismatch",detail,"a Unit success has no element payload")
            slices.scalar_literal(typ,op["onError"],detail)
        else:
            typ=self.term(op["result"])
            if typ not in SCALARS and not variable(typ):
                reject("ResultTypeMismatch",detail,"the result of an allocation match must be scalar")
            arms=[a["variant"] for a in op["arms"]]
            if len(arms)!=len(set(arms)):
                reject("DuplicateArm",detail,"each allocation Result variant may occur once")
            if set(arms)!=set(VARIANTS):
                reject("NonExhaustiveMatch",detail,"every allocation Result variant requires an arm")
            for arm in op["arms"]:
                if arm["yield"]=="const":
                    slices.scalar_literal(typ,arm["value"],detail)
                elif arm["variant"]!="Ok" or payload!=typ:
                    reject("ResultTypeMismatch",detail,"only Ok carries the declared payload")
            if self.registry:
                op["sumLayout"]=self.closed_match(payload,typ,op["arms"],detail)
            op["result"]=slices.exported(typ)
        state.values[op["id"]] = (typ,None)

    def operation(self,op,state,detail):
        tag,key=op["op"],op["id"]
        src=op.get("source")
        if tag.startswith("result."):
            self.result_operation(op,state,detail)
        elif tag=="provider.new":
            for k in ("slots","bytes"):
                if k in op:
                    self.bound(state,op[k],detail)
            self.open_failure(op,state,detail)
            state.providers[key]=Provider(op["kind"])
        elif tag.startswith("provider."):
            p=self.provider(state,src,detail,tag=="provider.close")
            if tag=="provider.close":
                if "onError" in op:
                    self.open_failure(op,state,detail)
                p.closed=True
            elif tag=="provider.used":
                if "onError" in op:
                    self.open_failure(op,state,detail)
                state.values[key]=("U32",None)
            elif tag=="provider.probe":
                if op["token"] not in state.tokens:
                    reject("ResourceTypeMismatch",detail,"probe requires the identity of an allocation")
                self.bind_result(op,state,"U8")
            else:
                if p.kind!="arena":
                    reject("ProviderKindMismatch",dict(detail,provider=src),"reset requires an arena")
                self.bind_result(op,state,"Unit")
        elif tag=="buf.new":
            provider=op["provider"]
            self.provider(state,provider,detail)
            element=self.term(op["element"])
            if element not in SCALARS and not variable(element):
                reject("ElementTypeMismatch",detail,"Buf requires a supported scalar element")
            for k in ("capacity","alignment"):
                self.bound(state,op[k],detail)
            self.open_failure(op,state,detail)
            region=self.qid+"."+key
            self.bind_buffer(state,key,element,region,provider,"live")
            op["element"]=slices.exported(element)
            op["memory"]={"region":region,"owner":key,"provider":provider,"effect":"allocate"}
        elif tag.startswith("buf."):
            self.buffer_operation(op,state,detail)
        elif tag=="slice.borrow" and src in state.buffers:
            self.buf_access(state,src,"exclusive" if op["mode"]=="mut" else "share",detail)
            return super().operation(op,state,detail)
        elif tag.startswith("array.") and src in state.buffers:
            reject("ResourceTypeMismatch",dict(detail,owner=src),"Buf access must use Buf operations")
        else:
            return super().operation(op,state,detail)
        for k in ("capacity","alignment","slots","bytes","index","value"):
            if isinstance(op.get(k),str):
                op[k]=state.aliases.get(op[k],op[k])
        return True

    def buffer_operation(self,op,state,detail):
        tag,key,src=op["op"][4:],op["id"],op["source"]
        action={"push":"change-length","pop":"change-length","write":"write","free":"free",
                "reserve":"reserve","move":"move"}.get(tag,"observe")
        buf=self.buf_access(state,src,action,detail,op.get("provider"))
        facts=dict(detail,owner=src,loan=src,region=buf.region)
        op["memory"]={"region":buf.region,"owner":src,"provider":buf.provider,"effect":tag}
        if tag in ("free","move") and "onError" in op:
            self.open_failure(op,state,detail)
        if tag=="free":
            op["provider"]=buf.provider
            buf.state="freed"
        elif tag=="move":
            buf.state="moved"
            self.bind_buffer(state,key,buf.element,buf.region,buf.provider,"live")
        elif tag in ("len","capacity","empty"):
            state.values[key]=("U8" if tag=="empty" else "U32",None)
        elif tag=="identity":
            state.tokens.add(key)
        elif tag=="reserve":
            self.bound(state,op["capacity"],facts)
            self.bind_result(op,state,"Unit")
        else:
            self.copied(buf.element,facts)
            if tag in ("read","write"):
                idx=self.bound(state,op["index"],facts)
                # U32_MAX cannot select a valid byte or word in any Buf.
                if idx!=0xffffffff:
                    self.conflicts(state,state.arrays[src],idx,idx+1 if idx is not None else None,
                                   "mut" if tag=="write" else "read",facts)
            if tag in ("push","write"):
                self.mem.element(self.scalar(state,op["value"],facts)[0],buf.element,facts)
            self.bind_result(op,state,buf.element if tag in ("read","pop") else "Unit")


def analyze(model,image,budget):
    plan=slices.analyze(model,image,budget,AllocationProgram)
    plan["format"]="AURA.Core1.AllocationSIR/1"
    return plan
