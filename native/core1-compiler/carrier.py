"""Serialize the native R2 operation plan into the frozen W5 backend's CJ1 input."""
from pathlib import Path
import sys

ARCHIVE = Path(__file__).resolve().parents[2] / "archive/core0-rc1"
sys.path.insert(0,str(ARCHIVE))
from w2.tests import programs as c


PAIR = {"array":2,"element":"U32"}


def storage(typ):
    return PAIR if isinstance(typ,dict) else typ


def literal(typ,number):
    return {typ.lower():number}


def binding(fid):
    return "b."+fid


class Function:
    def __init__(self,f):
        self.f=f
        self.blocks=[]
        self.block="entry"
        self.params=[]
        self.ops=[]
        self.count=0
        self.values={p["id"]:c.p(p["id"]) for p in f["params"]}
        self.fault=None

    def key(self):
        self.count+=1
        return "g"+str(self.count)

    def finish(self,term):
        self.blocks.append(c.block(self.block,self.ops,term,self.params))

    def begin(self,block,params=()):
        self.block,self.params,self.ops=block,list(params),[]

    def node(self,op,*args):
        key=self.key()
        self.ops.append(c.n(key,op,*args))
        return c.v(key)

    def error(self):
        if self.fault is None:
            self.fault=self.key()
        return self.fault

    def join(self,block,typ):
        self.begin(block,[c.param("value",typ)])
        return c.bp(block,"value")

    def array_word(self,place,index):
        dest=self.key()
        self.finish(c.n(self.key(),"array.read",place,{"u32":index},c.edge(dest),c.edge(self.error())))
        return self.join(dest,"U32")

    def narrow(self,value):
        result=self.node("u32.convert.exact",value)
        dest=self.key()
        self.finish(c.n(self.key(),"matchResult",result,[
            {"tag":"Ok","edge":c.edge(dest)},{"tag":"OutOfRange","edge":c.edge(self.error())}]))
        return self.join(dest,"U8")

    def arm_value(self,arm,payload,typ):
        action=arm["lower"]
        if action=="const":
            return literal(typ,arm["value"])
        if action=="equal":
            # Payloads occupy a zero-extended U32 word, for both registered widths.
            eq=self.node("u32.eq",payload,{"u32":arm["value"]})
            yes,no,done=self.key(),self.key(),self.key()
            self.finish(c.n(self.key(),"condbr",eq,c.edge(yes),c.edge(no)))
            for label,bit in ((yes,1),(no,0)):
                self.begin(label)
                self.finish(c.br(self.key(),done,{"u8":bit}))
            return self.join(done,"U8")
        if action=="widen" or (action=="payload" and typ=="U32"):
            return payload
        if action=="payload" and typ=="U8":
            return self.narrow(payload)
        raise ValueError("unsupported native arm instruction "+str(action))

    def switch(self,op):
        place=self.node("stack.place",PAIR)
        self.node("ref.store",place,self.values[op["value"]])
        tag=self.array_word(place,0)
        payload=self.array_word(place,1)
        done=self.key()
        arms=op["arms"]
        targets=[self.key() for _ in arms]
        for arm,branch in zip(arms,targets):
            after=self.key()
            test=self.node("u32.eq",tag,{"u32":arm["tag"]})
            self.finish(c.n(self.key(),"condbr",test,c.edge(branch),c.edge(after)))
            self.begin(after)
        self.finish(c.br(self.key(),self.error()))
        for arm,branch in zip(arms,targets):
            self.begin(branch)
            value=self.arm_value(arm,payload,op["result"])
            self.finish(c.br(self.key(),done,value))
        return self.join(done,op["result"])

    def checked_add(self,op):
        typ=op["type"]
        result=self.node(typ.lower()+".add.checked",self.values[op["left"]],self.values[op["right"]])
        ok,err,done=self.key(),self.key(),self.key()
        self.finish(c.n(self.key(),"matchResult",result,[
            {"tag":"Ok","edge":c.edge(ok)},{"tag":"Overflow","edge":c.edge(err)}]))
        value=self.join(ok,typ)
        self.finish(c.br(self.key(),done,value))
        self.begin(err)
        self.finish(c.br(self.key(),done,literal(typ,op["overflow"])))
        return self.join(done,typ)

    def emit(self):
        f=self.f
        mid,fid=f["id"].split(".")
        for op in f["ops"]:
            instr=op["lower"]
            if instr=="const":
                value=literal(op["type"],op["value"])
            elif instr=="pack":
                payload={"u32":0} if op["value"] is None else self.values[op["value"]]
                if op["payloadType"]=="U8":
                    payload=self.node("u8.widen",payload)
                value=self.node("array.make",PAIR,[{"u32":op["tag"]},payload])
            elif instr=="call":
                target_id=op["resolvedCallee"]
                owner,target=target_id.split(".")
                args=[] if op["arg"] is None else [self.values[op["arg"]]]
                key=self.key()
                self.ops.append(c.call(key,target if owner==mid else binding(target_id),
                                       *args,imported=owner!=mid))
                value=c.v(key)
            elif instr=="switch":
                value=self.switch(op)
            elif instr=="add.checked":
                value=self.checked_add(op)
            else:
                raise ValueError("unsupported native lowering instruction "+str(instr))
            self.values[op["id"]]=value
        term=c.unit(self.key()) if f["result"]=="Unit" else c.ret(self.values[f["ret"]],self.key())
        self.finish(term)
        if self.fault:
            # Every admitted value has an in-range tag and payload; the guard has
            # defined, effect-free behavior even if an invalid carrier reaches it.
            self.begin(self.fault)
            self.finish(c.br(self.key(),self.fault))
        return c.fn(fid,[c.param(p["id"],storage(p["type"])) for p in f["params"]],
                    storage(f["result"]),self.blocks)


def encode(project,entry,functions,public):
    modules={}
    imports={}
    for f in functions:
        mid,fid=f["id"].split(".")
        mod=modules.setdefault(mid,c.mod(mid,[]))
        d=Function(f).emit()
        if not public[f["id"]]:
            d["visibility"]="private"
        mod["definitions"].append(d)
        if public[f["id"]]:
            mod["exports"].append({"id":"s."+fid,"view":"api","target":fid})
        for op in f["ops"]:
            if op["lower"]=="call" and op["resolvedCallee"].split(".")[0]!=mid:
                imports.setdefault(mid,set()).add(op["resolvedCallee"])
    for mid,calls in imports.items():
        for target in sorted(calls):
            owner,name=target.split(".")
            edge=c.link(project,modules[owner],name)
            edge["id"]=binding(target)
            modules[mid]["imports"].append(edge)
    mid,fid=entry.split(".")
    return c.cj1.encode(c.package(project,list(modules.values()),entry=fid,owner=mid))
