"""Core0 observation profile W7. The three input readers keep qualified identities.

The arithmetic and syscall reference meanings are inherited from the sealed W6
oracle. Storage, projected ranges, loan ancestry and frame exit are modeled here.
"""
from copy import deepcopy
from dataclasses import dataclass
from w6.oracle import (Machine as Previous, Place, Value, VOID, UNIT, MOVED, OutsideProfile, Stop,
                       literal, raw, need, scalar, source_values, choose_edge, fits as basic_fits)

UNINIT=Value("Uninitialized")
@dataclass(frozen=True)
class Address(Place):
    ref:bool=False

@dataclass(frozen=True)
class Nominal(Value):
    identity:tuple=()

def initialized(value):
    if value.tag=="Uninitialized":return False
    if value.tag=="Array":return all(usable(v) for v in value.item)
    if value.tag=="Record":return all(usable(v) for v in value.item.values())
    return True

def usable(value):
    return isinstance(value,Place) or isinstance(value,Value) and initialized(value)

class World(Previous):
    def __init__(self,decl,owners,responses,budget):
        super().__init__(responses,budget)
        self.decl=decl;self.owners=owners;self.ancestry={};self.frames=[];self.storage_budget=budget
    def qualify(self,addr):
        pid=self.owners[addr["module"]]
        need(addr.get("project",pid)==pid,"nominal owner mismatch")
        return (pid,addr["module"],addr["def"])
    def blank(self,typ):
        # Count logical elements, including zero-byte Unit, over all dimensions
        # and all dynamic stack allocations in this same observation.
        self.storage_budget-=1
        need(self.storage_budget>=0,"oracle aggregate budget")
        if isinstance(typ,dict) and "array" in typ:
            need(typ["array"]<=self.storage_budget,"oracle aggregate budget")
            return Value("Array",[self.blank(typ["element"]) for _ in range(typ["array"])])
        if isinstance(typ,dict) and "nominal" in typ:
            key=self.qualify(typ["nominal"]);d=self.decl[key]
            if d["kind"]=="record":
                return Nominal("Record",{f["id"]:self.blank(f["type"]) for f in d["fields"]},key)
        return UNIT if typ=="Unit" else UNINIT
    def value_type(self,v,t):
        if isinstance(t,dict) and "nominal" in t:
            return isinstance(v,Nominal) and v.identity==self.qualify(t["nominal"])
        if isinstance(t,dict) and "array" in t:
            return v.tag=="Array" and len(v.item)==t["array"] and all(self.value_type(x,t["element"]) for x in v.item)
        return basic_fits(v,t)
    def constant(self,typ,obj):
        if isinstance(typ,dict) and "nominal" in typ:
            key=self.qualify(typ["nominal"]);d=self.decl[key]
            if d["kind"]=="enum":return Nominal("Enum",obj["variant"],key)
            fields={f["id"]:f["type"] for f in d["fields"]}
            return Nominal("Record",{f["field"]:self.constant(fields[f["field"]],f["value"]) for f in obj["fields"]},key)
        if isinstance(typ,dict) and "array" in typ:return Value("Array",[self.constant(typ["element"],x) for x in obj["array"]])
        return literal(obj)
    def static(self,decls):
        for k,d in decls.items():
            if d["kind"]=="static":self.cells["static/"+"/".join(k)]=self.constant(d["type"],d["initial"])
    def assert_right(self,p,write=False):
        need(isinstance(p,Place),"place required")
        if p.token is not None:need(p.token in self.active,"expired borrow")
        need(not write or p.mode=="write","illegal write")
        ancestors=self.ancestry.get(p.token,set())
        for token,other in self.active.items():
            if token==p.token or token in ancestors or other.base!=p.base:continue
            n=min(len(p.path),len(other.path))
            if other.path[:n]==p.path[:n]:
                need(not write and other.mode=="read","overlapping incompatible loan")
    def peek(self,p):
        value=self.cells[p.base]
        for k in p.path:value=value.item[k]
        return value
    def get(self,p):
        self.assert_right(p);v=self.peek(p);need(usable(v),"uninitialized or moved read");return v
    def store(self,p,v):
        self.assert_right(p,True)
        if not p.path:self.cells[p.base]=deepcopy(v);return
        parent=self.peek(Address(p.base,p.path[:-1],p.mode,p.token))
        parent.item[p.path[-1]]=deepcopy(v)
    def close(self,token,site,implicit=False):
        need(token in self.active,"expired borrow")
        need(not any(token in self.ancestry[k] for k in self.active),"parent ended before child")
        p=self.active.pop(token)
        self.events.append({"kind":"borrow.close" if implicit else "borrow.end","at":site,"address":raw(p)})
    def step(self,where,op):
        pid,mid,fid,bid,nid=where
        site=super().step((mid,fid,bid,nid),op)
        site["project"]=pid
        return site
    def enter(self,key,signature,args,go,ports):
        need(len(args)==len(signature["parameters"]) and all(self.value_type(v,p["type"]) for p,v in zip(signature["parameters"],args)),"call argument types")
        self.serial+=1;scope="/".join(key)+"#"+str(self.serial);self.frames.append((scope,[]))
        before=self.ports;self.ports=ports if len(self.frames)==1 else before & ports
        self.grants.append(any(x.get("kind")=="Emit" and x.get("port")=="stdout" for x in signature["effects"]))
        try:
            v=go(scope)
            need(self.value_type(v,signature["result"]),"function return type")
            for token in reversed(self.frames[-1][1]):
                if token in self.active:self.close(token,{"function":list(key)},True)
            return v
        finally:
            self.frames.pop();self.grants.pop();self.ports=before
    def resolve_op(self,op,args,vals,site,scope,invoke,callee):
        at=scope+"/"+site["node"]
        if op=="stack.place":
            self.cells[at]=self.blank(args[0]);return Address(at)
        if op=="static.place":return Address("static/"+"/".join(self.qualify(args[0])),mode="read")
        if op in ("borrow.read","borrow.write"):
            p=vals[0];mode=op.split(".")[1];self.assert_right(p,mode=="write")
            if mode=="read":self.get(p)
            self.loan_id+=1;tok=self.loan_id
            ref=Address(p.base,p.path,mode,tok,True)
            self.ancestry[tok]=self.ancestry.get(p.token,set())|({p.token} if p.token is not None else set())
            self.active[tok]=ref;self.frames[-1][1].append(tok)
            self.events.append({"kind":op,"at":site,"address":raw(ref)});return ref
        if op=="borrow.end":self.close(vals[0].token,site);return UNIT
        if op in ("copy","move") and isinstance(vals[0],Address) and not vals[0].ref:
            p=vals[0];value=deepcopy(self.get(p));self.memory(site,"read",p,value)
            if op=="move":
                self.store(p,UNINIT);self.moves.append(site);self.events.append({"kind":"move","at":site,"value":raw(value)})
            return value
        if op=="record.make":
            k=self.qualify(args[0]["nominal"]);return Nominal("Record",{f["field"]:deepcopy(v) for f,v in zip(args[1],vals,strict=True)},k)
        if op=="enum.make":return Nominal("Enum",args[1],self.qualify(args[0]["nominal"]))
        if op=="record.field":
            p=vals[0];return Address(p.base,p.path+(args[1],),p.mode,p.token)
        if op=="ref.store":
            p,v=vals;self.store(p,v);self.memory(site,"write",p,v);return UNIT
        return self.primitive(op,args,vals,site,scope,invoke,callee)
    def transfer(self,op,args,vals,site,scope):
        if op in ("array.read","array.write"):
            p,i=vals[:2];arr=self.peek(p);need(arr.tag=="Array" and i.tag=="U32","typed array index")
            if i.item>=len(arr.item):self.fail(site,"Bounds");return "Bounds",VOID
            el=Address(p.base,p.path+(i.item,),p.mode,p.token)
            if op=="array.write":
                self.store(el,vals[2]);self.memory(site,"write-element",el,vals[2]);return "Ok",VOID
            v=self.get(el);self.memory(site,"read-element",el,v);return "Ok",deepcopy(v)
        return self.terminate(op,args,vals,site,scope)

# Where an SSA value is an owner, observing its address and reading the value
# must use the same backing cell for the entire dynamic invocation.
class Registers:
    def __init__(self,world,scope):
        self.w=world;self.scope=scope;self.values={};self.owners={}
    def set(self,key,v):
        self.values[key]=v
        if key in self.owners:self.w.cells[self.owners[key].base]=deepcopy(v)
    def get(self,key,place=False):
        v=self.values[key];need(v is not MOVED,"use after move")
        if isinstance(v,Address):
            if not v.ref and not place:return v
            return v
        if place and key not in self.owners:
            p=Address(self.scope+"/owner:"+key);self.owners[key]=p;self.w.cells[p.base]=deepcopy(v)
        if key in self.owners:return self.owners[key] if place else self.w.get(self.owners[key])
        return v
    def moved(self,key):
        v=self.values[key]
        if isinstance(v,Address) and not v.ref:return # storage can be reinitialized.
        if key in self.owners:self.w.store(self.owners[key],UNINIT)
        self.values[key]=MOVED

def lvalue(op):
    return op in ("array.read","array.write","ref.load","ref.store","record.field","borrow.read","borrow.write","port.write")

def ref_id(v):
    if "node" in v:return "v:"+v["node"]
    if "block" in v:return "arg:"+v["block"]+":"+v["param"]
    if "param" in v:return "p:"+v["param"]
    return None

def schema_from_pkgs(pkgs):
    defs={};owners={};imports={};ports={}
    for pkg in pkgs:
        project=pkg["project"]["id"];ports[project]=set(pkg["project"]["ports"])
        for m in pkg["modules"]:
            mid=m["id"];need(mid not in owners,"multiple module providers");owners[mid]=project
            for d in m["definitions"]:defs[project,mid,d["id"]]=d
    for pkg in pkgs:
        for m in pkg["modules"]:
            for b in m["imports"]:
                addr=b["expected"];imports[pkg["project"]["id"],m["id"],b["id"]]=(owners[addr["module"]],addr["module"],addr["def"])
    return defs,owners,imports,ports

def schema_from_ir(ir):
    return ({tuple(d["key"]):d for d in ir["types"]},
            {mid:pid for pid,mid in ir["modules"]},
            {p["input"]["id"]:set(p["input"]["ports"]) for p in ir["projects"]})

def run_blocks(functions,defs,owners,imports,ports,entry,responses,budget,typed=False):
    w=World(defs,owners,responses,budget);w.static(defs)
    def invoke(key,arguments):
        f=functions[key]
        return w.enter(key,f["contract"],arguments,lambda scope:execute(key,f,scope,arguments),ports[key[0]])
    def execute(key,f,scope,arguments):
        reg=Registers(w,scope)
        for p,v in zip(f["contract"]["parameters"],arguments,strict=True):reg.set("p:"+p["id"],v)
        bs={b["id"]:b for b in f["blocks"]};bid=f["entry"]
        def read(v,place=False):
            ident=ref_id(v)
            if ident is not None:return reg.get(ident,place)
            return literal(v)
        while True:
            b=bs[bid]
            for n in [*b["operations"],b["terminator"]]:
                op=n["op"];args=n["args"];site=w.step((*key,bid,n["id"]),op)
                refs=source_values(op,args)
                vals=[read(v,j==0 and lvalue(op)) for j,v in enumerate(refs)]
                if typed:
                    need(all("type" in x for x in n["operands"]),"untyped SIR operand")
                    need([o["value"] for o in n["operands"]][:len(refs)]==refs,"SIR operand correspondence")
                if n is b["terminator"]:
                    arm,value=w.transfer(op,args,vals,site,scope)
                    if arm is None:return value
                    edge=choose_edge(op,args,arm);out=([value] if value is not VOID else [])+[read(v) for v in edge["args"]]
                    bid=edge["target"];need(bid in bs,"unknown CFG target")
                    for p,v in zip(bs[bid]["parameters"],out,strict=True):reg.set("arg:"+bid+":"+p["id"],v)
                    break
                callee=None
                if op=="call":
                    if typed:callee=tuple(n["callee"])
                    elif "local" in args[0]:callee=(*key[:2],args[0]["local"])
                    else:callee=imports[(*key[:2],args[0]["binding"])]
                value=w.resolve_op(op,args,vals,site,scope,invoke,callee)
                if op=="move" and ref_id(args[0]) is not None:reg.moved(ref_id(args[0]))
                reg.set("v:"+n["id"],value)
    return w.report(invoke,entry)

def operational(ir,entry,responses,budget):
    defs,owners,ports=schema_from_ir(ir);w=World(defs,owners,responses,budget);w.static(defs)
    fs={tuple(f["id"]):f for f in ir["functions"]}
    def invoke(key,args):
        f=fs[key];return w.enter(key,f["signature"],args,lambda scope:execute(key,f,args,scope),ports[key[0]])
    def execute(key,f,args,scope):
        regs=Registers(w,scope);vals={v["id"]:v["definition"] for v in f["values"]}
        for p,v in zip(f["signature"]["parameters"],args,strict=True):regs.set("p:"+p["id"],v)
        for k,d in vals.items():
            if d["kind"]=="literal":regs.set(k,literal(d["literal"]))
        bs={b["id"]:b for b in f["blocks"]};edges={(e["from"],e["arm"]):e for e in f["edges"]}
        bid=f["entry"]
        while True:
            b=bs[bid]
            for n in [*b["operations"],b["terminator"]]:
                op=n["opcode"];site=w.step((*key,bid,n["origin"]["node"]),op)
                v=[regs.get(o["value"],j==0 and lvalue(op)) for j,o in enumerate(n["operands"])]
                if n is b["terminator"]:
                    arm,result=w.transfer(op,n["args"],v,site,scope)
                    if arm is None:return result
                    edge=edges[bid,arm];out=[]
                    for k in edge["arguments"]:
                        d=vals[k]
                        if d["kind"]=="payload":
                            need(d["edge"]==edge["id"] and result is not VOID,"edge payload");out.append(result)
                        else:out.append(regs.get(k))
                    bid=edge["to"]
                    for k,x in zip(bs[bid]["parameters"],out,strict=True):regs.set(k,x)
                    break
                value=w.resolve_op(op,n["args"],v,site,scope,invoke,tuple(n["callee"]) if n["callee"] else None)
                if op=="move" and vals[n["operands"][0]["value"]]["kind"]!="literal":regs.moved(n["operands"][0]["value"])
                if n["result"] is not None:regs.set(n["result"],value)
    return w.report(invoke,entry)

def observe_layers(packages,sir,oir,primary_revision,responses=(),budget=50000):
    p=next(p for p in packages if p["revisionID"]==primary_revision)
    e=p["project"]["entry"];entry=(p["project"]["id"],e["module"],e["def"])
    defs,owners,imports,ports=schema_from_pkgs(packages)
    fs={k:d["body"] for k,d in defs.items() if d["kind"]=="function"}
    s=run_blocks(fs,defs,owners,imports,ports,entry,responses,budget)
    decl,owners,ports=schema_from_ir(sir)
    fs={tuple(f["id"]):{"contract":f["signature"],"entry":f["entry"],"blocks":f["blocks"]} for f in sir["functions"]}
    t=run_blocks(fs,decl,owners,{},ports,entry,responses,budget,True)
    o=operational(oir,entry,responses,budget)
    return s,t,o

def observe(package,*,responses=(),budget=50000):
    defs,owners,imports,ports=schema_from_pkgs([package]);e=package["project"]["entry"]
    return run_blocks({k:d["body"] for k,d in defs.items() if d["kind"]=="function"},
                      defs,owners,imports,ports,(package["project"]["id"],e["module"],e["def"]),responses,budget)

