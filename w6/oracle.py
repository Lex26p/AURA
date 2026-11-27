"""Bounded observational reference for Core0. No compiler or backend imports."""
from copy import deepcopy
from dataclasses import dataclass
import operator


class OutsideProfile(RuntimeError):
    """The independent oracle cannot establish the behavior of this input."""


@dataclass(frozen=True)
class Value:
    tag:str
    item:object=None


@dataclass(frozen=True)
class Place:
    base:str
    path:tuple=()
    mode:str="write"
    token:int|None=None


UNIT=Value("Unit")
VOID=object()
MOVED=object()
OPS={"eq":operator.eq,"ne":operator.ne,"lt":operator.lt,"le":operator.le,"gt":operator.gt,"ge":operator.ge}
LIMITS={"U8":255,"U32":4294967295}

def need(condition,reason):
    if not condition:raise OutsideProfile(reason)

def scalar(tag,n):
    if tag in LIMITS:need(type(n) is int and 0<=n<=LIMITS[tag],tag+" domain")
    if tag=="Bool":need(type(n) is bool,"Bool domain")
    return Value(tag,n)

def raw(v):
    if isinstance(v,Place):return {"place":v.base,"path":list(v.path),"right":v.mode}
    if v is VOID:return {"uninitialized":True}
    if not isinstance(v,Value):raise OutsideProfile("invalid observation value")
    if v.tag=="Array":return [raw(x) for x in v.item]
    if v.tag=="Record":return {k:raw(x) for k,x in v.item.items()}
    if v.tag=="Result":
        tag,item=v.item
        return {"ok":raw(item)} if tag=="Ok" else {"err":tag}
    return v.item

def literal(obj):
    for k,t in (("u8","U8"),("u32","U32"),("bool","Bool"),("unit","Unit")):
        if k in obj:return UNIT if t=="Unit" else scalar(t,obj[k])
    if "array" in obj:return Value("Array",[literal(x) for x in obj["array"]])
    if "enum" in obj:return Value("Enum",obj["variant"])
    if "fields" in obj:return Value("Record",{f["field"]:literal(f["value"]) for f in obj["fields"]})
    if "ok" in obj:return Value("Result",("Ok",literal(obj["ok"])))
    if "err" in obj:return Value("Result",(obj["err"],UNIT))
    raise OutsideProfile("literal "+str(obj)[:100])

def fits(value,declared):
    if isinstance(declared,str):return isinstance(value,Value) and value.tag==declared
    if "ref" in declared:return isinstance(value,Place) and (declared["ref"]=="read" or value.mode=="write")
    if "array" in declared:
        return (isinstance(value,Value) and value.tag=="Array" and len(value.item)==declared["array"]
                and all(fits(v,declared["element"]) for v in value.item))
    if "result" in declared:return isinstance(value,Value) and value.tag=="Result"
    return isinstance(value,Value) and value.tag in ("Record","Enum")

def checked(op,values):
    bits,action,*_=op.split(".");tag=bits.upper()
    need(tag in LIMITS and all(isinstance(v,Value) and v.tag==tag for v in values),"numeric operand type")
    a=values[0].item
    if action=="widen":return scalar("U32",a)
    if action=="convert":res=a;tag="U8";error="OutOfRange"
    else:
        b=values[1].item
        if action in OPS:return scalar("Bool",OPS[action](a,b))
        opfun={"add":operator.add,"sub":operator.sub,"mul":operator.mul}.get(action)
        need(opfun is not None,"numeric operation")
        res=opfun(a,b);error="Underflow" if res<0 else "Overflow"
    return Value("Result",("Ok",scalar(tag,res))) if 0<=res<=LIMITS[tag] else Value("Result",(error,UNIT))

class Stop(Exception):
    def __init__(self,code):self.code=code

class Machine:
    def __init__(self, responses, budget):
        self.remaining=budget;self.responses=iter(responses)
        self.cells={};self.active={};self.moves=[];self.events=[];self.errors=[];self.packets=[]
        self.grants=[];self.ports=set();self.serial=0;self.loan_id=0;self.counts={};self.sites=[]
    def step(self,where,op):
        self.remaining-=1
        if self.remaining<0:raise OutsideProfile("dynamic observation budget")
        self.counts[op]=self.counts.get(op,0)+1
        return {"module":where[0],"function":where[1],"block":where[2],"node":where[3],"op":op}
    def fail(self,site,error):
        self.errors.append(dict(site,error=error))
    def memory(self,site,op,addr,value):
        self.events.append({"kind":op,"at":site,"base":addr.base,"path":list(addr.path),"value":raw(value)})
    def assert_right(self,p,write=False):
        need(isinstance(p,Place),"place required")
        if p.token is not None:need(p.token in self.active,"expired borrow")
        need(not write or p.mode=="write","illegal write")
        for token,other in self.active.items():
            if token==p.token or other.base!=p.base:continue
            shorter=min(len(p.path),len(other.path))
            overlap=other.path[:shorter]==p.path[:shorter]
            need(not overlap or (not write and other.mode=="read"),"overlapping incompatible loan")
    def get(self,p):
        self.assert_right(p);v=self.cells[p.base]
        for k in p.path:v=v.item[k]
        need(v is not VOID,"uninitialized read")
        return v
    def store(self,p,value):
        self.assert_right(p,True)
        if not p.path:self.cells[p.base]=deepcopy(value);return
        v=self.cells[p.base]
        for k in p.path[:-1]:v=v.item[k]
        v.item[p.path[-1]]=deepcopy(value)
    def address(self,v,owner):
        if isinstance(v,Place):return v
        self.cells[owner]=deepcopy(v);return Place(owner)
    def call(self,signature,arguments,execute):
        formals=signature["parameters"]
        need(len(formals)==len(arguments) and all(fits(v,p["type"]) for p,v in zip(formals,arguments)),"call argument types")
        grant=any(e.get("kind")=="Emit" and e.get("port")=="stdout" for e in signature["effects"])
        self.grants.append(grant)
        try:
            value=execute()
            need(fits(value,signature["result"]),"function return type")
            return value
        finally:
            self.grants.pop()
    def primitive(self,op,args,vals,site,frame,invoke,callee):
        point=frame+"/"+site["node"]
        if op.startswith(("u8.","u32.")):
            result=checked(op,vals)
            if result.tag=="Result" and result.item[0]!="Ok":self.fail(site,result.item[0])
            return result
        if op=="call":return invoke(callee,vals)
        if op in ("copy","move"):
            if op=="move":
                self.moves.append(site);self.events.append({"kind":"move","at":site,"value":raw(vals[0])})
            return deepcopy(vals[0])
        if op=="stack.place":
            self.cells[point]=VOID;return Place(point)
        if op=="static.place":return Place("static/"+args[0]["module"]+"/"+args[0]["def"],mode="read")
        if op=="ref.load":
            p=vals[0];value=self.get(p);self.memory(site,"read",p,value);return deepcopy(value)
        if op=="ref.store":
            p,value=vals;self.store(p,value);self.memory(site,"write",p,value);return UNIT
        if op in ("borrow.read","borrow.write"):
            original=vals[0];mode=op.split(".")[1];self.assert_right(original,mode=="write")
            self.loan_id+=1;p=Place(original.base,original.path,mode,self.loan_id);self.active[p.token]=p
            self.events.append({"kind":op,"at":site,"address":raw(p)});return p
        if op=="borrow.end":
            p=vals[0];need(p.token in self.active,"double borrow.end");del self.active[p.token]
            self.events.append({"kind":op,"at":site,"address":raw(p)});return UNIT
        if op=="array.make":
            need(len(vals)==args[0]["array"],"array arity");return Value("Array",deepcopy(vals))
        if op=="record.make":return Value("Record",{d["field"]:deepcopy(v) for d,v in zip(args[1],vals,strict=True)})
        if op=="record.field":
            p=self.address(vals[0],point+"/owner");return Place(p.base,p.path+(args[1],),p.mode,p.token)
        if op=="enum.make":return Value("Enum",args[1])
        if op=="result.ok":return Value("Result",("Ok",vals[0]))
        if op=="result.err":return Value("Result",(args[1],UNIT))
        if op in ("port.write","port.emit034"):
            required="stdout.bytes/1" if op=="port.write" else "stdout034/1"
            need(required in self.ports and self.grants and all(self.grants),"external action exceeds port/contract grant")
            if op=="port.write":
                data=vals[0];data=self.get(data) if isinstance(data,Place) else data
                need(data.tag=="Array" and all(v.tag=="U8" for v in data.item),"port.write input")
                requested=bytes(raw(data))
            else:
                tag,payload=vals[0].item;code=payload.item if tag=="Ok" else 256
                requested=code.to_bytes(2,"little")
            reply=next(self.responses,len(requested))
            need(type(reply) is int and reply<=len(requested),"invalid environment response")
            actual=requested[:max(0,reply)]
            if actual:self.packets.append(actual)
            self.events.append({"kind":"external","at":site,"requestHex":requested.hex(),"actualHex":actual.hex(),"response":reply})
            if reply!=len(requested):
                err="WriteFailure" if reply<0 else "ShortWrite";self.fail(site,err)
                if op=="port.emit034":raise Stop(74)
                return Value("Result",(err,UNIT))
            return UNIT if op=="port.emit034" else Value("Result",("Ok",scalar("U32",reply)))
        raise OutsideProfile("unsupported operation "+op)
    def terminate(self,op,args,vals,site,frame):
        if op=="return":return None,vals[0]
        if op=="return.unit":return None,UNIT
        if op=="br":return "jump",VOID
        if op=="condbr":
            need(vals[0].tag=="Bool","conditional Bool");return ("true" if vals[0].item else "false"),VOID
        if op=="enum.match":return vals[0].item,VOID
        if op in ("matchResult","result.propagate"):
            need(vals[0].tag=="Result","match Result")
            tag,value=vals[0].item
            if op=="result.propagate" and tag!="Ok":
                target=next(k["to"] for k in args[2] if k["from"]==tag)
                return None,Value("Result",(target,UNIT))
            return tag,value if tag=="Ok" else VOID
        if op in ("array.read","array.write"):
            p=self.address(vals[0],frame+"/"+site["node"]+"/array");v=self.get(p);need(v.tag=="Array","array place")
            need(vals[1].tag=="U32","U32 index");i=vals[1].item
            if i>=len(v.item):self.fail(site,"Bounds");return "Bounds",VOID
            el=Place(p.base,p.path+(i,),p.mode,p.token)
            if op=="array.write":
                self.store(el,vals[2]);self.memory(site,"write-element",el,vals[2]);return "Ok",VOID
            value=self.get(el);self.memory(site,"read-element",el,value);return "Ok",deepcopy(value)
        raise OutsideProfile("unsupported terminator "+op)
    def report(self,invoke,entry):
        try:
            v=invoke(entry,[]);need(v.tag=="U8","hosted entry returns U8");exit_code=v.item
            need(not self.active,"outstanding loans on normal return")
        except Stop as s:exit_code=s.code
        return {"exitCode":exit_code,"stdoutHex":b"".join(self.packets).hex(),"stderrHex":"",
                "packetsHex":[b.hex() for b in self.packets],"firstFailure":self.errors[0] if self.errors else None,
                "errors":self.errors,"memory":{k:raw(v) for k,v in self.cells.items()},"rights":{"moves":self.moves,
                "active":[raw(p) for p in self.active.values()]},"trace":self.events,"executedOps":dict(sorted(self.counts.items()))}

def source_values(op,args):
    if op.startswith(("u8.","u32.")):return args
    if op in ("copy","move","ref.load","ref.store","borrow.read","borrow.write","borrow.end","port.write","port.emit034","return"):return args
    if op in ("condbr","matchResult","enum.match","result.propagate","record.field"):return args[:1]
    if op in ("array.read","array.write"):return args[:-2]
    if op=="array.make":return args[1]
    if op=="record.make":return [a["value"] for a in args[1]]
    if op=="result.ok":return args[1:]
    if op=="call":return args[2]
    return []

def choose_edge(op,args,arm):
    if op=="br":return args[0]
    if op=="condbr":return args[1 if arm=="true" else 2]
    if op in ("array.read","array.write"):return args[-2 if arm=="Ok" else -1]
    if op=="result.propagate":return args[1]
    return next(c["edge"] for c in args[1] if c["tag"]==arm)

def observe(package, *, responses=(), budget=50000):
    machine=Machine(responses,budget);machine.ports=set(package["project"]["ports"]);functions={};routes={}
    for module in package["modules"]:
        mid=module["id"]
        for d in module["definitions"]:
            key=(mid,d["id"])
            if d["kind"]=="function":functions[key]=d["body"]
            if d["kind"]=="static":machine.cells["static/"+mid+"/"+d["id"]]=literal(d["initial"])
        for imp in module["imports"]:routes[mid,imp["id"]]=(imp["expected"]["module"],imp["expected"]["def"])
    def invoke(key,arguments):
        return machine.call(functions[key]["contract"],arguments,lambda:execute(key,arguments))
    def execute(key,arguments):
        body=functions[key];machine.serial+=1;frame=f"{key[0]}/{key[1]}#{machine.serial}"
        registers={("p",p["id"]):v for p,v in zip(body["contract"]["parameters"],arguments,strict=True)}
        blocks={b["id"]:b for b in body["blocks"]};bid=body["entry"]
        def address(v):
            if "node" in v:return ("v",v["node"])
            if "block" in v:return ("b",v["block"],v["param"])
            if "param" in v:return ("p",v["param"])
        def read(v):
            k=address(v)
            if k is None:return literal(v)
            value=registers[k];need(value is not MOVED,"use after move");return value
        while True:
            b=blocks[bid]
            for n in b["operations"]+[b["terminator"]]:
                op=n["op"];args=n["args"];node=n["id"];site=machine.step((*key,bid,node),op)
                vals=[read(v) for v in source_values(op,args)]
                if n is b["terminator"]:
                    arm,payload=machine.terminate(op,args,vals,site,frame)
                    if arm is None:return payload
                    edge=choose_edge(op,args,arm)
                    actual=([payload] if payload is not VOID else [])+[read(v) for v in edge["args"]]
                    bid=edge["target"];need(bid in blocks,"unknown CFG target")
                    for p,item in zip(blocks[bid]["parameters"],actual,strict=True):registers["b",bid,p["id"]]=item
                    break
                callee=None
                if op=="call":
                    if "callee" in n:
                        need(isinstance(n["callee"],list) and len(n["callee"])==3,"SIR resolved call")
                        callee=tuple(n["callee"][-2:])
                    else:callee=(key[0],args[0]["local"]) if "local" in args[0] else routes[key[0],args[0]["binding"]]
                value=machine.primitive(op,args,vals,site,frame,invoke,callee)
                if op=="move" and address(args[0]) is not None:registers[address(args[0])]=MOVED
                registers["v",node]=value
    e=package["project"]["entry"]
    return machine.report(invoke,(e["module"],e["def"]))

def observe_oir(oir, entry, *, responses=(), budget=50000):
    machine=Machine(responses,budget)
    table={tuple(f["id"][-2:]):f for f in oir["functions"]}
    machine.ports=set(next(p["input"]["ports"] for p in oir["projects"] if p["input"]["id"]==oir["project"]))
    for d in oir["types"]:
        if d["kind"]=="static":machine.cells["static/"+"/".join(d["key"][-2:])]=literal(d["initial"])
    def invoke(key,args):
        return machine.call(table[key]["signature"],args,lambda:execute(key,args))
    def execute(key,args):
        f=table[key];machine.serial+=1;frame=f"{key[0]}/{key[1]}#{machine.serial}"
        call_args=dict(zip((p["id"] for p in f["signature"]["parameters"]),args,strict=True))
        defs={v["id"]:v["definition"] for v in f["values"]};ssa={}
        for v,d in defs.items():
            if d["kind"]=="literal":ssa[v]=literal(d["literal"])
            if d["kind"]=="parameter":ssa[v]=call_args[d["name"]]
        blocks={b["id"]:b for b in f["blocks"]}
        edges={(e["from"],e["arm"]):e for e in f["edges"]};bid=f["entry"]
        while True:
            b=blocks[bid]
            for n in b["operations"]+[b["terminator"]]:
                op=n["opcode"];origin=n["origin"]["node"]
                where=machine.step((*key,bid,origin),op);vals=[ssa[d["value"]] for d in n["operands"]]
                need(all(v is not MOVED for v in vals),"moved SSA value")
                if n is b["terminator"]:
                    arm,payload=machine.terminate(op,n["args"],vals,where,frame)
                    if arm is None:return payload
                    edge=edges[bid,arm];actual=[]
                    for ident in edge["arguments"]:
                        d=defs[ident]
                        if d["kind"]=="payload":
                            need(d["edge"]==edge["id"] and payload is not VOID,"wrong SSA edge payload");actual.append(payload)
                        else:actual.append(ssa[ident])
                    bid=edge["to"];ssa.update(zip(blocks[bid]["parameters"],actual,strict=True));break
                value=machine.primitive(op,n["args"],vals,where,frame,invoke,tuple(n["callee"][-2:]) if n["callee"] else None)
                if op=="move" and n["operands"] and defs[n["operands"][0]["value"]]["kind"]!="literal":ssa[n["operands"][0]["value"]]=MOVED
                if n["result"] is not None:ssa[n["result"]]=value
    return machine.report(invoke,tuple(entry))


def observe_sir(sir,entry,*,responses=(),budget=50000):
    """Use serialized SIR signatures, typed operand references and resolved calls."""
    modules={}
    def defs(mid):
        return modules.setdefault(mid,{"id":mid,"imports":[],"definitions":[]})["definitions"]
    for d in sir["types"]:
        if d["kind"]=="static":defs(d["key"][-2]).append(dict(d,id=d["key"][-1]))
    for f in sir["functions"]:
        mid,fid=f["id"][-2:]
        for b in f["blocks"]:
            for n in [*b["operations"],b["terminator"]]:
                refs=source_values(n["op"],n["args"])
                if n["op"]=="br":edges=n["args"]
                elif n["op"]=="condbr":edges=n["args"][1:]
                elif n["op"] in ("matchResult","enum.match"):edges=[arm["edge"] for arm in n["args"][1]]
                elif n["op"] in ("array.read","array.write"):edges=n["args"][-2:]
                elif n["op"]=="result.propagate":edges=n["args"][1:2]
                else:edges=[]
                refs=[*refs,*(arg for edge in edges for arg in edge["args"])]
                need(refs==[x["value"] for x in n["operands"]],"typed SIR operand references")
                need(all("type" in v for v in n["operands"]),"typed SIR inputs")
        defs(mid).append({"id":fid,"kind":"function","body":{"contract":f["signature"],"blocks":f["blocks"],"entry":f["entry"]}})
    ports=next(p["input"]["ports"] for p in sir["projects"] if p["input"]["id"]==sir["project"])
    shell={"project":{"ports":ports,"entry":{"module":entry[0],"def":entry[1]}},"modules":list(modules.values())}
    return observe(shell,responses=responses,budget=budget)
