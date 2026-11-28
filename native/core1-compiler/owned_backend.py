"""Generate ordinary W5 code for typed vector transfer, commit and recursive destruction."""
from carrier import Function,c
from flow_backend import BRIDGE,Emitter,word

LIB="R9OwnedOps"
STORAGE_ABI={name:("aura_owned_"+symbol,argc) for name,symbol,argc in (
    ("allocate","allocate",3),("getWord","read",2),("setWord","write",3),("release","free",1),
    ("observe","observe",0),("lease","new_lease",2),("leaseId","lease_id",1),
    ("leaseProvider","lease_provider",1),("leaseValue","lease_value",1),("finishLease","finish_lease",1),
    ("requireStorage","require",1),("finished","finished",0))}

# Header words describe an allocated block of slots. Only indices below LENGTH
# have initialized elements with an outstanding destruction obligation.
LENGTH,CAPACITY,LIMIT,DATA=range(4)


class Helpers:
    def __init__(self,plan):
        self.types=plan["types"]
        self.numbers={key:i for i,key in enumerate(sorted(self.types))}
        self.jobs={}

    def name(self,method,typ):
        key=(method,typ)
        if key not in self.jobs:
            self.jobs[key]=method+str(self.numbers[typ])
        return self.jobs[key]

    def compile(self):
        ready={}
        external=set()
        while len(ready)<len(self.jobs):
            for job,name in list(self.jobs.items()):
                if job not in ready:
                    fn=Helper(self,name,job)
                    ready[job]=fn.emit()
                    external.update(fn.imports)
        definitions=list(ready.values())
        return c.mod(LIB,definitions,exports=[d["id"] for d in definitions]),external


class OwnedCode(Emitter):
    def handle(self,typ):
        return self.types[typ]["kind"] in ("lease","vec","loan")

    def physical(self,typ):
        return "U32" if self.handle(typ) else super().physical(typ)

    def words(self,typ,value):
        return [value] if self.handle(typ) else super().words(typ,value)

    def from_words(self,typ,values):
        return values[0] if self.handle(typ) else super().from_words(typ,values)

    def helper(self,method,typ,args):
        return self.invoke(LIB,self.helpers.name(method,typ),args)

    def get(self,token,offset):
        return self.native("getWord",token,offset)

    def set(self,token,offset,value):
        self.native("setWord",token,offset,value)

    def drop(self,typ,value):
        if not self.types[typ]["copy"]:
            self.helper("drop",typ,[value])

    def relative(self,index,stride):
        return index if stride==1 else self.arithmetic("U32","mul",index,word(stride))

    def plus(self,base,offset):
        return base if not offset else self.arithmetic("U32","add",base,word(offset))

    def unpack(self,record,value):
        flat=self.words(record,value)
        return {field["id"]:self.from_words(field["type"],flat[field["offset"]:field["offset"]+
                    self.types[field["type"]]["words"]]) for field in self.types[record]["fields"]}


class Helper(OwnedCode):
    """One specialized typed helper. Raw storage words never cross the public ABI."""
    def __init__(self,helpers,name,job):
        self.helpers=helpers
        self.types=helpers.types
        self.module,self.name=LIB,name
        self.method,self.typ=job
        self.element=self.types[self.typ].get("element")
        self.stride=self.types[self.element]["words"] if self.element else 0
        self.imports=set()
        Function.__init__(self,{"params":[]})

    def emit(self):
        self.begin("entry")
        params,result={"new":(["U32","U32"],self.typ),"push":([self.typ,self.element],"U8"),
                       "take":([self.typ],self.element),"drop":([self.typ],"Unit")}[self.method]
        formals=[c.param("a"+str(i),self.physical(t)) for i,t in enumerate(params)]
        getattr(self,self.method+"_body")(*[c.p(p["id"]) for p in formals])
        if self.fault:
            self.begin(self.fault)
            self.native("fault")
            self.finish(c.br(self.key(),self.fault))
        return c.fn(self.name,formals,self.physical(result),self.blocks)

    def new_body(self,capacity,limit):
        header=self.native("requireStorage",self.native("allocate",word(4),word(1),word(4)))
        data=self.native("requireStorage",self.native("allocate",capacity,word(self.stride),limit))
        for field,value in ((LENGTH,word(0)),(CAPACITY,capacity),(LIMIT,limit),(DATA,data)):
            self.set(header,word(field),value)
        self.finish(c.ret(header,self.key()))

    def push_body(self,header,value):
        length=self.get(header,word(LENGTH))
        capacity=self.get(header,word(CAPACITY))
        original=self.get(header,word(DATA))
        grow,copy,advance,replace,append,refused=[self.key() for _ in range(6)]
        newlen=self.plus(length,1)
        index=self.relative(length,self.stride)
        enough=self.node("u32.lt",length,capacity)
        self.finish(c.n(self.key(),"condbr",enough,c.edge(append,original),c.edge(grow)))
        self.begin(grow)
        quota=self.get(header,word(LIMIT))
        fresh=self.native("allocate",newlen,word(self.stride),quota)
        failed=self.node("u32.eq",fresh,word(0))
        self.finish(c.n(self.key(),"condbr",failed,c.edge(refused),c.edge(copy,word(0))))
        self.begin(refused)
        self.finish(c.ret({"u8":0},self.key()))
        pos=self.join(copy,"U32")
        more=self.node("u32.lt",pos,index)
        self.finish(c.n(self.key(),"condbr",more,c.edge(advance),c.edge(replace)))
        self.begin(advance)
        self.set(fresh,pos,self.get(original,pos))
        next_pos=self.plus(pos,1)
        self.finish(c.br(self.key(),copy,next_pos))
        self.begin(replace)
        # Once allocation has succeeded, these bounded word operations cannot
        # fail for an admitted handle. Transfer the initialized prefix intact.
        self.set(header,word(DATA),fresh)
        self.set(header,word(CAPACITY),newlen)
        self.native("release",original)
        self.finish(c.br(self.key(),append,fresh))
        dst=self.join(append,"U32")
        for i,w in enumerate(self.words(self.element,value)):
            self.set(dst,self.plus(index,i),w)
        self.set(header,word(LENGTH),newlen)
        self.finish(c.ret({"u8":1},self.key()))

    def take_body(self,header):
        length=self.get(header,word(LENGTH))
        sub=self.node("u32.sub.checked",length,word(1))
        ready=self.key()
        self.finish(c.n(self.key(),"matchResult",sub,[{"tag":"Ok","edge":c.edge(ready)},
                                                     {"tag":"Underflow","edge":c.edge(self.error())}]))
        last=self.join(ready,"U32")
        data=self.get(header,word(DATA))
        start=self.relative(last,self.stride)
        words=[self.get(data,self.plus(start,i)) for i in range(self.stride)]
        value=self.from_words(self.element,words)
        self.set(header,word(LENGTH),last)
        self.finish(c.ret(value,self.key()))

    def drop_body(self,value):
        info=self.types[self.typ]
        kind=info["kind"]
        if kind=="lease":
            self.native("finishLease",value)
        elif kind=="vec":
            if not self.types[self.element]["copy"]:
                top,body,end=self.key(),self.key(),self.key()
                self.finish(c.br(self.key(),top))
                self.begin(top)
                empty=self.node("u32.eq",self.get(value,word(LENGTH)),word(0))
                self.finish(c.n(self.key(),"condbr",empty,c.edge(end),c.edge(body)))
                self.begin(body)
                element=self.helper("take",self.typ,[value])
                self.drop(self.element,element)
                self.finish(c.br(self.key(),top))
                self.begin(end)
            self.native("release",self.get(value,word(DATA)))
            self.native("release",value)
        elif kind=="record":
            fields=self.unpack(self.typ,value)
            for field in reversed(info["fields"]):
                self.drop(field["type"],fields[field["id"]])
        elif kind=="sum":
            words=self.words(self.typ,value)
            end=self.key()
            for variant in info["variants"]:
                yes,no=self.key(),self.key()
                test=self.node("u32.eq",words[0],word(variant["tag"]))
                self.finish(c.n(self.key(),"condbr",test,c.edge(yes),c.edge(no)))
                self.begin(yes)
                typ=variant["type"]
                if not self.types[typ]["copy"]:
                    self.drop(typ,self.from_words(typ,words[1:1+self.types[typ]["words"]]))
                self.finish(c.br(self.key(),end))
                self.begin(no)
            self.finish(c.br(self.key(),self.error()))
            self.begin(end)
        else:
            raise ValueError("unhandled owned layout "+self.typ)
        self.finish(c.unit(self.key()))


class OwnedEmitter(OwnedCode):
    def __init__(self,fn,plan,symbols,helpers):
        self.helpers=helpers
        self.is_entry=fn["id"]==plan["entry"]
        super().__init__(fn,plan,symbols)

    def operation(self,op):
        tag,typ=op["op"],op["type"]
        if tag=="lease.observe":
            self.native("observe")
            return None
        if tag=="lease.new": return self.native("lease",self.ref(op["provider"]),self.ref(op["value"]))
        if tag in ("lease.id","lease.value","lease.provider"):
            return self.native({"lease.id":"leaseId","lease.value":"leaseValue","lease.provider":"leaseProvider"}[tag],
                               self.ref(op["source"]))
        if tag=="vec.new": return self.helper("new",typ,[self.ref(op["capacity"]),self.ref(op["limit"])])
        if tag=="vec.len": return self.get(self.ref(op["source"]),word(LENGTH))
        if tag=="vec.borrow": return self.ref(op["source"])
        if tag=="loan.end": return None
        if tag=="move": return self.ref(op["value"])
        if tag=="drop":
            self.drop(*self.values[op["value"]])
            return None
        return super().operation(op)

    def terminate(self,t):
        tag=t["op"]
        if tag=="return" and self.is_entry:
            self.native("finished")
        if tag=="unpack":
            typ,source=self.values[t["source"]]
            fields={"$field."+key:v for key,v in self.unpack(typ,source).items()}
            self.finish(c.n(self.key(),"br",self.edge(t["to"],fields)))
        elif tag=="vec.push":
            typ,source=self.values[t["source"]]
            done=self.helper("push",typ,[source,self.ref(t["value"])])
            ok=self.node("u8.ne",done,{"u8":0})
            self.finish(c.n(self.key(),"condbr",ok,self.edge(t["ok"]),self.edge(t["error"])))
        elif tag in ("vec.take","vec.remove"):
            typ,source=self.values[t["source"]]
            empty=self.node("u32.eq",self.get(source,word(LENGTH)),word(0))
            take=self.key()
            self.finish(c.n(self.key(),"condbr",empty,self.edge(t["error"]),c.edge(take)))
            self.begin(take)
            value=self.helper("take",typ,[source])
            if tag=="vec.remove":
                self.drop(self.types[typ]["element"],value)
            self.finish(c.n(self.key(),"br",self.edge(t["ok"],{"$value":value})))
        else:
            super().terminate(t)
