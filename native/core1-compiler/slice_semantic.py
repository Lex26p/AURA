"""Semantic admission and specialization of synchronous borrowed ranges for Core1."""
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Optional

from frontend import Diagnostic
from generic_semantic import COPY, SCALARS, Program, module_of, variable
from generics import Specialization
from slice_frontend import MEMORY_OPS, inspect, is_slice
from slice_wire import BorrowEngine, STAGE
import wire

HOST_SOURCES = ("slice_frontend.py", "slice_semantic.py", "slice_wire.py", "generic_frontend.py",
                "generic_semantic.py", "generics.py", "generic_wire.py")


def reject(code, detail, reason):
    raise Diagnostic(code, {**detail, "reason":reason}, *STAGE)


def scalar_literal(typ, value, detail):
    # A literal in a universally checked scalar position must fit every
    # supported instantiation, including U8.
    maximum = 0xffffffff if typ=="U32" else 255
    if not (typ in SCALARS or variable(typ)) or type(value) is not int or not 0<=value<=maximum:
        reject("ElementTypeMismatch", detail, "literal does not fit its scalar type")


def view_type(t):
    return isinstance(t,tuple) and t[0]=="slice"


def exported(t):
    if view_type(t):
        return {"slice":exported(t[1]),"region":t[2],"mode":t[3]}
    return {"param":t[2]} if variable(t) else t


def absolute(base, relative):
    # Only applied after the native half-open range check. Every derived end is
    # bounded by its parent's exclusive end, which is at most U32_MAX.
    return base+relative if base is not None and relative is not None else None


@dataclass
class Loan:
    element: object
    region: str
    mode: str
    start: Optional[int]
    end: Optional[int]
    length: Optional[int]
    parent: Optional[str] = None
    state: str = "active"
    formal: bool = False


@dataclass
class Frame:
    names: set = field(default_factory=set)
    values: dict = field(default_factory=dict)
    arrays: dict = field(default_factory=dict)
    loans: dict = field(default_factory=dict)
    aliases: dict = field(default_factory=dict)

    def declare(self, key, detail):
        if key in self.names:
            reject("DuplicateDefinition",detail,"duplicate SSA, owner or loan identifier")
        self.names.add(key)


class MemoryProgram(Program):
    read_structure = staticmethod(inspect)
    dialect = "memory"

    @staticmethod
    def extended_function(f):
        return (is_slice(f["result"]) or any(is_slice(p["type"]) for p in f["params"])
                or isinstance(f["ret"],dict) or any(op["op"] in MEMORY_OPS for op in f["ops"]))

    def checker(self,*args):
        return CheckedFunction(self,*args)

    def __init__(self, model, image):
        self.read_structure(model)
        self.image = image
        self.generic = {"id":"generics","version":1} in model["project"]["requires"]
        self.memory_functions = set()
        callers = {}
        for mod in model["modules"]:
            for f in mod["functions"]:
                qid = mod["id"]+"."+f["id"]
                if self.extended_function(f):
                    self.memory_functions.add(qid)
                for op in f["ops"]:
                    if op["op"]=="call":
                        callers.setdefault(op["function"],set()).add(qid)
        todo = list(self.memory_functions)
        while todo:
            for caller in callers.get(todo.pop(),()):
                if caller not in self.memory_functions:
                    self.memory_functions.add(caller)
                    todo.append(caller)
        self.memory = BorrowEngine(image)
        super().__init__(model,image)

    def import_closures(self):
        visible = super().import_closures()
        # R2 modules without an explicit import list share a project namespace.
        # An explicit list, or generics/1, adopts R3's pinned import closure.
        if not self.generic:
            for mid,mod in self.mods.items():
                if "imports" not in mod:
                    visible[mid] = sorted(self.mods)
        return visible

    def term(self, raw, scope, unit=False):
        if is_slice(raw):
            self.memory.escape("aggregate",{"definition":scope[1],"region":raw["region"],
                                            "loan":raw["region"]})
        return super().term(raw,scope,unit)

    def signature_type(self, raw, key):
        if not is_slice(raw):
            return self.term(raw,key)
        elem = self.term(raw["slice"],key)
        if elem not in SCALARS and not variable(elem):
            reject("ElementTypeMismatch",{"definition":key[1],"region":raw["region"]},
                   "slice elements in this ABI must be U8 or U32")
        return ("slice",elem,raw["region"],raw["mode"])

    def check_body(self, qid):
        # All function bodies are checked before concrete instances are selected,
        # including functions that are never called by this entry point.
        if qid in self.memory_functions:
            return self.checker(qid).run()
        return super().check_body(qid)


class CheckedFunction:
    frame_type = Frame
    export_type = staticmethod(exported)
    def __init__(self, program, qid, registry=None, env=None, node=None, chain=()):
        self.p,self.qid,self.registry = program,qid,registry
        self.mem = program.memory
        self.key = ("function",qid)
        self.env,self.node,self.chain = env or {},node,chain
        self.signature,self.result = program.signatures[qid]
        self.result = self.actual(self.result)

    def actual(self,t):
        if view_type(t):
            return ("slice",self.actual(t[1]),t[2],t[3])
        return self.p.substitute(t,self.env,{"definition":self.qid})

    def term(self,raw):
        return self.actual(self.p.term(raw,self.key))

    def run(self):
        f = self.p.functions[self.qid]
        state = self.frame_type()
        params = []
        for key,symbolic in self.signature:
            typ = self.actual(symbolic)
            state.names.add(key)
            params.append({"id":key,"type":self.export_type(typ)})
            self.bind_parameter(state,key,typ)
        if view_type(self.result):
            self.mem.escape("return",{"definition":self.qid,"region":self.result[2],"loan":f["ret"] if isinstance(f["ret"],str) else self.result[2]})
        if self.result not in SCALARS and not variable(self.result):
            reject("UnsupportedOperation",{"definition":self.qid},"memory functions return a scalar")
        body = self.check_block(f,state,["entry"])
        return {"id":self.qid,"public":f["public"],"params":params,"result":exported(self.result),**body}

    def bind_parameter(self,state,key,typ):
        if view_type(typ):
            state.loans[key] = Loan(typ[1],typ[2],typ[3],0,None,None,formal=True)
        else:
            if typ not in SCALARS and not variable(typ):
                reject("UnsupportedOperation",{"definition":self.qid,"parameter":key},
                       "memory function parameters require a scalar or a borrowed slice")
            state.values[key] = (typ,None)

    def scalar(self,state,key,detail):
        if key not in state.values:
            if key in state.loans:
                self.mem.escape("scalar",dict(detail,region=state.loans[key].region,loan=key))
            reject("UnknownValue",detail,"expected a live scalar SSA value: "+key)
        return state.values[key]

    def bound(self,state,operand,detail):
        if type(operand) is int:
            return operand
        typ,known = self.scalar(state,operand,detail)
        self.mem.element(typ,"U32",detail)
        return known

    def loan(self,state,key,detail):
        if key not in state.loans:
            reject("UnknownValue",dict(detail,loan=key),"expected a loan in this scope")
        return state.loans[key]

    def ensure_exit(self,state,detail):
        # Ending a region may never silently drop a split child or a local loan;
        # the caller's formal loan is released by synchronous return.
        for key,loan in state.loans.items():
            if loan.parent and loan.state!="ended":
                self.mem.end("suspended",1,dict(detail,loan=key,region=loan.region,parent=loan.parent))
        live = [k for k,v in state.loans.items() if v.state!="ended" and not v.formal]
        if live:
            self.mem.exit(live,dict(detail,loan=live[0],region=state.loans[live[0]].region))
        self.mem.exit(0,detail)

    def check_block(self,body,state,path):
        ops = []
        for source in body["ops"]:
            op = dict(source)
            detail = {"definition":self.qid,"operation":op["id"],"path":path}
            state.declare(op["id"],detail)
            emit = self.operation(op,state,detail)
            if emit:
                for key in ("left","right","start","end","mid","index","arg","value"):
                    operand = op.get(key)
                    if isinstance(operand,str):
                        op[key] = state.aliases.get(operand,operand)
                ops.append(op)
        raw = body["ret"]
        detail = {"definition":self.qid,"path":path}
        if isinstance(raw,dict):
            self.mem.element(self.scalar(state,raw["if"],detail)[0],"U8",detail)
            ret = {"if":state.aliases.get(raw["if"],raw["if"])}
            for side in ("then","else"):
                ret[side] = self.check_block(raw[side],deepcopy(state),path+[side])
        else:
            if raw in state.loans:
                self.mem.escape("return",dict(detail,loan=raw,region=state.loans[raw].region))
            self.mem.element(self.scalar(state,raw,detail)[0],self.result,detail)
            self.ensure_exit(state,detail)
            ret = state.aliases.get(raw,raw)
        return {"ops":ops,"ret":ret}

    def failure_edge(self,op,state,detail,unknown):
        # Check even a presently unreachable handler. It may become reachable
        # in another accepted instantiation. It sees the state before the op.
        if "onBounds" not in op:
            if unknown:
                reject("UnprovenBounds",detail,"dynamic range requires an explicit Bounds continuation")
            return
        target = op["onBounds"]
        here = dict(detail,path=detail["path"]+[op["id"]+".Bounds"])
        if isinstance(target,dict):
            op["onBounds"] = self.check_block(target,deepcopy(state),here["path"])
        else:
            scalar_literal(self.result,target,here)
            self.ensure_exit(state,here)

    def conflicts(self,state,owner,lo,hi,mode,detail):
        rows = [(v.region,v.start,v.end,v.mode,key) for key,v in state.loans.items() if v.state!="ended"]
        self.mem.conflict(owner.region,lo,hi,mode,rows,detail)

    def copied(self,typ,detail):
        if variable(typ):
            self.p.engine.copy(COPY,self.p.requirements[typ],detail)
        elif typ not in SCALARS:
            reject("ElementTypeMismatch",detail,"element has no certified scalar copy representation")

    def call(self,op,state,detail):
        callee = op["function"]
        if callee not in self.p.functions:
            reject("UnknownFunction",detail,"unknown synchronous call target")
        mid = module_of(self.qid)
        self.p.access(callee,mid)
        if module_of(callee)!=mid and not self.p.functions[callee]["public"]:
            reject("InaccessibleDefinition",detail,"cross-module call requires a public definition")
        signature,result = self.p.signatures[callee]
        form = signature[0][1] if signature else None
        arg = op["arg"]
        if bool(signature)!=(arg is not None):
            reject("CallSignatureMismatch",detail,"wrong number of value arguments")
        formal,actual,detail = self.argument(op,state,detail,form,arg)
        params = self.p.params["function",callee]
        if "typeArgs" in op:
            args = tuple(self.term(t) for t in op.pop("typeArgs"))
            self.p.engine.arity(len(args),len(params),detail)
        elif params:
            args = self.p.engine.infer(formal,actual,params,detail)
        else:
            args = ()
        bind = dict(zip(params,args))
        self.p.entails(params,args,self.qid)
        if formal is not None:
            self.mem.element(actual,self.p.substitute(formal,bind,detail),detail)
        if view_type(result):
            self.mem.escape("return",dict(detail,region=result[2]))
        result = self.p.substitute(result,bind,detail)
        if result not in SCALARS and not variable(result):
            reject("UnsupportedOperation",detail,"calls from a memory function must return a scalar")
        if self.registry:
            op["function"] = self.registry.function(callee,args,mid,self.chain,self.node)
        return result

    def argument(self,op,state,detail,form,arg):
        actual = None
        if view_type(form):
            loan = self.loan(state,arg,detail)
            detail = dict(detail,loan=arg,region=loan.region)
            self.mem.access(loan.state,loan.mode,form[3]=="mut",detail)
            actual = loan.element
            op["memory"] = {"region":loan.region,"loan":arg,"formalRegion":form[2],
                            "mode":form[3],"effect":"synchronous-call","release":"return"}
            formal = form[1]
        else:
            actual = self.scalar(state,arg,detail)[0] if form is not None else None
            formal = form
        return formal,actual,detail

    def operation(self,op,state,detail):
        tag,key = op["op"],op["id"]
        src = op.get("source")
        if src is not None:
            loan = state.loans.get(src) or state.arrays.get(src)
            detail = dict(detail,loan=src,region=loan.region if loan else src)
        if tag=="array.new":
            elem = self.term(op["element"])
            if elem not in SCALARS:
                reject("ElementTypeMismatch",detail,"a local array must have a concrete scalar element type")
            for val in op["values"]:
                scalar_literal(elem,val,detail)
            n = len(op["values"])
            region = self.qid+"."+key
            state.arrays[key] = Loan(elem,region,"mut",0,n,n)
            op["element"] = elem
            op["memory"] = {"region":region,"effect":"create-owner","length":n}
        elif tag in ("slice.borrow","slice.sub"):
            if tag=="slice.borrow":
                if src not in state.arrays:
                    reject("UnknownValue",detail,"borrow requires a local array owner")
                parent = state.arrays[src]
            else:
                parent = self.loan(state,src,detail)
                self.mem.access(parent.state,parent.mode,op["mode"]=="mut",detail)
            start = self.bound(state,op["start"],detail)
            end = self.bound(state,op["end"],detail)
            length = self.mem.bounds(start,end,parent.length,detail)
            dynamic = start is None or end is None or (parent.length is None and end!=0)
            self.failure_edge(op,state,detail,dynamic)
            lo,hi = absolute(parent.start,start),absolute(parent.start,end)
            if tag=="slice.borrow":
                self.conflicts(state,parent,lo,hi,op["mode"],detail)
            elif parent.mode=="mut":
                parent.state = "suspended"
            if length is None and start is not None and end is not None:
                length = end-start
            state.loans[key] = Loan(parent.element,parent.region,op["mode"],lo,hi,length,
                                    src if tag=="slice.sub" else None)
            op["memory"] = {"region":parent.region,"loan":key,"source":src,"mode":op["mode"],
                            "start":lo,"end":hi,"effect":"borrow","guard":dynamic}
        elif tag=="slice.split":
            parent = self.loan(state,src,detail)
            mid = self.bound(state,op["mid"],detail)
            self.mem.split(parent.mode,parent.state,mid,parent.length,detail)
            dynamic = mid is None or (parent.length is None and mid!=0)
            self.failure_edge(op,state,detail,dynamic)
            left,right = op["left"],op["right"]
            state.declare(left,detail)
            state.declare(right,detail)
            pivot = absolute(parent.start,mid)
            tail = parent.length-mid if mid is not None and parent.length is not None else None
            parent.state = "suspended"
            state.loans[left] = Loan(parent.element,parent.region,"mut",parent.start,pivot,mid,src)
            state.loans[right] = Loan(parent.element,parent.region,"mut",pivot,parent.end,tail,src)
            op["memory"] = {"region":parent.region,"loan":src,"children":[left,right],"effect":"split",
                            "disjoint":True,"guard":dynamic}
        elif tag=="loan.end":
            loan = self.loan(state,src,detail)
            children = [k for k,v in state.loans.items() if v.parent==src and v.state!="ended"]
            self.mem.end(loan.state,children,detail)
            loan.state = "ended"
            restored = None
            if loan.parent and not any(v.parent==loan.parent and v.state!="ended" for v in state.loans.values()):
                state.loans[loan.parent].state = "active"
                restored = loan.parent
            op["memory"] = {"region":loan.region,"loan":src,"effect":"end","restored":restored}
        elif tag in ("slice.len","slice.empty"):
            loan = self.loan(state,src,detail)
            self.mem.access(loan.state,loan.mode,False,detail)
            known = loan.length
            empty = tag=="slice.empty"
            state.values[key] = ("U8" if empty else "U32",int(known==0) if empty and known is not None else known)
            op["memory"] = {"region":loan.region,"loan":src,"effect":"observe-range"}
        elif tag in ("slice.read","slice.write","array.read","array.write"):
            is_owner,write = tag.startswith("array"),tag.endswith("write")
            if is_owner:
                if src not in state.arrays:
                    reject("UnknownValue",detail,"array access requires the original owner")
                loan = state.arrays[src]
            else:
                loan = self.loan(state,src,detail)
                self.mem.access(loan.state,loan.mode,write,detail)
            self.copied(loan.element,detail)
            if write:
                value = self.scalar(state,op["value"],detail)[0]
                self.mem.element(value,loan.element,detail)
            idx = self.bound(state,op["index"],detail)
            result = "U8" if write else loan.element
            if "onBounds" in op:
                scalar_literal(result,op["onBounds"],detail)
            failed = False
            try:
                self.mem.index(idx,loan.length,detail)
            except Diagnostic as exc:
                if exc.code!="Bounds" or "onBounds" not in op:
                    raise
                failed = True
            unknown = idx is None or loan.length is None
            if unknown and "onBounds" not in op:
                reject("UnprovenBounds",detail,"dynamic element access requires an explicit Bounds result")
            if is_owner and not failed:
                # A successful path necessarily has idx < length <= U32_MAX.
                self.conflicts(state,loan,idx,idx+1 if idx is not None else None,"mut" if write else "read",detail)
            state.values[key] = (result,op["onBounds"] if failed else None)
            op["memory"] = {"region":loan.region,"loan":src,"effect":"write" if write else "read",
                            "guard":unknown or failed,"boundsFailureWrites":False}
        elif tag=="escape":
            self.loan(state,src,detail)
            self.mem.escape(op["target"],detail)
        elif tag=="construct" and op["value"] in state.loans:
            source = op["value"]
            self.mem.escape("aggregate",dict(detail,region=state.loans[source].region,loan=source))
        elif tag=="bound.add":
            a,b = (self.bound(state,op[k],detail) for k in ("left","right"))
            known = self.mem.add(a,b,detail)
            self.failure_edge(op,state,detail,known is None)
            state.values[key] = ("U32",known)
        elif tag=="const":
            typ = self.term(op["type"])
            if typ not in SCALARS:
                reject("TypeArgumentMismatch",detail,"const requires a concrete scalar")
            scalar_literal(typ,op["value"],detail)
            op["type"] = typ
            state.values[key] = (typ,op["value"])
        elif tag in ("eq","add"):
            (left,a),(right,b) = (self.scalar(state,op[k],detail) for k in ("left","right"))
            self.mem.element(left,right,detail)
            if left not in SCALARS:
                reject("TypeArgumentMismatch",detail,"numeric operation requires a known scalar representation")
            if tag=="eq":
                state.values[key] = ("U8",int(a==b) if None not in (a,b) else None)
            else:
                self.mem.element(left,self.term(op["type"]),detail)
                scalar_literal(left,op["overflow"],detail)
                n = a+b if None not in (a,b) else None
                if n is not None and n>(255 if left=="U8" else 0xffffffff):
                    n = op["overflow"]
                op["type"] = left
                state.values[key] = (left,n)
        elif tag=="call":
            state.values[key] = (self.call(op,state,detail),None)
        elif tag=="copy":
            typ,n = self.scalar(state,op["value"],detail)
            self.copied(typ,detail)
            if self.registry:
                wid = self.registry.witness(COPY,typ,module_of(self.qid),detail)
                self.registry.record_witness(self.node,COPY,wid)
            state.values[key] = (typ,n)
            state.aliases[key] = state.aliases.get(op["value"],op["value"])
            return False
        else:
            reject("UnsupportedOperation",detail,"operation is outside the local slice-function ABI")
        return True


class MemorySpecialization(Specialization):
    def __init__(self, program, budget):
        super().__init__(program,budget)
        self.value_functions = set()

    def function(self, qid, args, scope, chain, parent=None):
        if qid not in self.p.memory_functions:
            symbol = super().function(qid,args,scope,chain,parent)
            self.value_functions.add(symbol)
            return symbol
        node,symbol,new,detail = self.start("function",qid,args,scope,chain,parent)
        if not new:
            return symbol
        if len(self.nodes)>32:
            reject("ResourceLimit",dict(detail,limit=32),"too many reachable functions")
        env = dict(zip(self.p.params["function",qid],args))
        record = self.p.checker(qid,self,env,node,detail["chain"]).run()
        record["id"] = symbol
        record["dialect"] = self.p.dialect
        self.functions[symbol] = record
        return symbol

    def admitted_values(self):
        """The frozen value pass accepts a complete unit with a U8 entry point.

        A verification-only entry allows scalar API helpers to keep their
        actual signatures. It is discarded before generating any application IR.
        """
        if not self.value_functions:
            return [],[]
        types = [{**d,"id":qid} for qid,d in sorted(self.types.items())]
        functions = [{**self.functions[qid],"id":qid} for qid in sorted(self.value_functions)]
        entry = self.p.entry
        if entry not in self.value_functions:
            entry = "SliceValidation.entry"
            while entry in self.functions:
                entry += "X"
            functions.append({"id":entry,"params":[],"result":"U8","ops":[
                {"op":"const","id":"zero","type":"U8","value":0}],"ret":"zero"})
        result = wire.analyze(self.p.image,types,functions,entry)
        if result["status"]!="Accepted":
            raise Diagnostic(result["code"],result,"semantic","concrete-instances")
        return result["types"],[{**f,"dialect":"value","public":self.functions[f["id"]]["public"]}
                                 for f in result["functions"] if f["id"] in self.value_functions]


def analyze(model, image, budget, program_type=MemoryProgram):
    p = program_type(model,image)
    registry = MemorySpecialization(p,budget)
    entry = registry.function(p.entry,(),module_of(p.entry),[])
    for root in getattr(p,"additional_roots",()):
        registry.function(root,(),module_of(root),[])
    for identity,row in registry.instances.items():
        row["dependencies"] = registry.dependencies((row["kind"],identity))
    receipt = {"budget":dict(budget),"entry":entry,"instances":[registry.instances[i] for i in sorted(registry.instances)],
               "checkedBodies":sorted(p.bodies),
               "interfaces":[{"interface":qid,"version":d["version"]} for qid,d in sorted(p.interfaces.items())]}
    types,functions = registry.admitted_values()
    functions.extend(f for key,f in registry.functions.items() if key not in registry.value_functions)
    return {"format":"AURA.Core1.SliceSIR/1","entry":entry,"project":model["project"],"types":types,
            "functions":sorted(functions,key=lambda f:f["id"]),"genericReceipt":receipt}
