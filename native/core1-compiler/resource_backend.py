"""Lower fallible ownership operations and concrete destructors to ordinary W5 blocks."""
from carrier import Function,c
from flow_backend import Emitter,word
from owned_backend import Helpers, OwnedEmitter, LIB

# An array result is returned through W5's caller-provided pointer. Status and
# both identity words are from the same locked native operation.
RESOURCE_ABI={name:("aura_owner_"+symbol,argc,*result) for name,symbol,argc,*result in (
    ("resourceLease","lease",2,3),("resourceVec","vec",5,3),
    ("resourceValue","value",2),("resourceProvider","provider",2),
    ("resourceLength","len",2,2),("reserveSlot","reserve",2),
    ("storeSlot","set_slot",4),("commitSlot","commit",2),
    ("itemWord","item",5),("lastIndex","last",2,2),("popSlot","pop",2),
    ("queueResource","queue",4,2),("completeQueue","release",2,3),("parkQueue","park",2))}


class ResourceCode:
    def handle(self,typ):
        # Resource handles, wide scalars and user aggregates follow the same
        # multiword calling convention. The R9 scalar handle codec is opt-in.
        return False

    def pieces(self,value,count):
        place=self.node("stack.place",{"array":count,"element":"U32"})
        self.node("ref.store",place,value)
        return [self.array_word(place,i) for i in range(count)]

    def zero_id(self):
        return self.from_words("U64",[word(0),word(0)])

    def halves(self,value):
        return self.words("U64",value)

    def invoke_on(self,fn,token,*args):
        return self.native(fn,*self.halves(token),*args)

    def queue(self,typ,value,tail):
        if self.types[typ]["copy"]:
            return tail
        return self.invoke(LIB,self.helpers.name("queue",typ),[value,tail])

    def item(self,element,token,index):
        coordinates=[*self.halves(token),*self.halves(index)]
        fields=[self.native("itemWord",*coordinates,word(i)) for i in range(self.types[element]["words"])]
        return self.from_words(element,fields)

    def increment(self,index):
        low,high=self.halves(index)
        ready,carry,end=self.key(),self.key(),self.key()
        addition=self.node("u32.add.checked",low,word(1))
        self.finish(c.n(self.key(),"matchResult",addition,[
            {"tag":"Ok","edge":c.edge(ready)},{"tag":"Overflow","edge":c.edge(carry)}]))
        answer=self.join(ready,"U32")
        self.finish(c.br(self.key(),end,self.from_words("U64",[answer,high])))
        self.begin(carry)
        next_high=self.arithmetic("U32","add",high,word(1))
        self.finish(c.br(self.key(),end,self.from_words("U64",[word(0),next_high])))
        return self.join(end,self.physical("U64"))


class Resources(Helpers):
    def compile(self):
        completed={}
        imports=set()
        while len(completed)<len(self.jobs):
            for job,name in list(self.jobs.items()):
                if job not in completed:
                    fn=QueueHelper(self,name,job[1])
                    completed[job]=fn.emit()
                    imports.update(fn.imports)
        definitions=list(completed.values())
        return c.mod(LIB,definitions,exports=[d["id"] for d in definitions]),imports


class QueueHelper(ResourceCode,Emitter):
    """Schedule every live field in reverse destruction order, without allocating."""
    def __init__(self,helpers,name,typ):
        Function.__init__(self,{"params":[]})
        self.helpers,self.typ,self.name=helpers,typ,name
        self.types,self.module,self.imports=helpers.types,LIB,set()

    def emit(self):
        typ=self.typ
        value,tail=c.p("value"),c.p("tail")
        layout=self.types[typ]
        kind=layout["kind"]
        self.begin("entry")
        if kind in ("lease","vec"):
            tail=self.invoke_on("queueResource",value,*self.halves(tail))
            if kind=="vec" and not self.types[layout["element"]]["copy"]:
                tail=self.vector(layout["element"],value,tail)
        elif kind=="record":
            flat=self.words(typ,value)
            for field in layout["fields"]:
                ft=field["type"]
                if not self.types[ft]["copy"]:
                    offset=field["offset"]
                    child=self.from_words(ft,flat[offset:offset+self.types[ft]["words"]])
                    tail=self.queue(ft,child,tail)
        elif kind=="sum":
            flat=self.words(typ,value)
            end=self.key()
            for variant in layout["variants"]:
                yes,no=self.key(),self.key()
                test=self.node("u32.eq",flat[0],word(variant["tag"]))
                self.finish(c.n(self.key(),"condbr",test,c.edge(yes),c.edge(no)))
                self.begin(yes)
                child=variant["type"]
                updated=tail
                if not self.types[child]["copy"]:
                    payload=self.from_words(child,flat[1:1+self.types[child]["words"]])
                    updated=self.queue(child,payload,tail)
                self.finish(c.br(self.key(),end,updated))
                self.begin(no)
            self.finish(c.br(self.key(),self.error()))
            tail=self.join(end,self.physical("U64"))
        else:
            raise ValueError("unhandled linear value "+typ)
        self.finish(c.ret(tail,self.key()))
        if self.fault:
            self.begin(self.fault)
            self.native("fault")
            self.finish(c.br(self.key(),self.fault))
        formals=[c.param("value",self.physical(typ)),c.param("tail",self.physical("U64"))]
        return c.fn(self.name,formals,self.physical("U64"),self.blocks)

    def vector(self,element,token,tail):
        count=self.halves(self.invoke_on("resourceLength",token))
        top,high,body,end=[self.key() for _ in range(4)]
        self.finish(c.br(self.key(),top,self.zero_id(),tail))
        value_type=self.physical("U64")
        self.begin(top,[c.param("index",value_type),c.param("chain",value_type)])
        index,head=c.bp(top,"index"),c.bp(top,"chain")
        low,upper=self.halves(index)
        test=self.node("u32.eq",low,count[0])
        self.finish(c.n(self.key(),"condbr",test,c.edge(high),c.edge(body)))
        self.begin(high)
        test=self.node("u32.eq",upper,count[1])
        self.finish(c.n(self.key(),"condbr",test,c.edge(end,head),c.edge(body)))
        self.begin(body)
        item=self.item(element,token,index)
        updated=self.queue(element,item,head)
        self.finish(c.br(self.key(),top,self.increment(index),updated))
        return self.join(end,value_type)


class ResourceEmitter(ResourceCode,OwnedEmitter):
    def operation(self,op):
        tag=op["op"]
        if tag in ("lease.id","release.identity"):
            return self.ref(op["source"])
        if tag in ("lease.value","lease.provider","release.park","vec.len"):
            fn={"lease.value":"resourceValue","lease.provider":"resourceProvider",
                "release.park":"parkQueue","vec.len":"resourceLength"}[tag]
            ret=self.invoke_on(fn,self.ref(op["source"]))
            return None if tag=="release.park" else ret
        return super().operation(op)

    def created_type(self,term):
        target=term["ok"]
        index=target["args"].index("$value")
        return self.blocks_by_id[target["block"]]["params"][index]["type"]

    def branch_result(self,term,reply,obligation):
        status,low,high=self.pieces(reply,3)
        token=self.from_words("U64",[low,high])
        error=self.from_words("StorageError",[status])
        good=self.node("u32.eq",status,word(0))
        ok_fields={} if obligation else {"$value":token}
        bad_fields={"$error":error}
        if obligation: bad_fields["$pending"]=token
        self.finish(c.n(self.key(),"condbr",good,self.edge(term["ok"],ok_fields),self.edge(term["error"],bad_fields)))

    def finish_queue(self,t,head):
        self.branch_result(t,self.invoke_on("completeQueue",head),True)

    def terminate(self,t):
        tag=t["op"]
        if tag=="lease.create":
            self.branch_result(t,self.native("resourceLease",self.ref(t["provider"]),self.ref(t["value"])),False)
        elif tag=="vec.create":
            element=self.types[self.created_type(t)]["element"]
            reply=self.native("resourceVec",*self.halves(self.ref(t["capacity"])),
                              word(self.types[element]["words"]),*self.halves(self.ref(t["limit"])))
            self.branch_result(t,reply,False)
        elif tag in ("drop.checked","release.retry"):
            typ,value=self.values[t["source"]]
            self.finish_queue(t,value if tag=="release.retry" else self.queue(typ,value,self.zero_id()))
        elif tag=="vec.push":
            source=self.ref(t["source"])
            element,value=self.values[t["value"]]
            handle=self.halves(source)
            status=self.native("reserveSlot",*handle)
            good=self.node("u32.eq",status,word(0))
            commit=self.key()
            err=self.from_words("StorageError",[status])
            self.finish(c.n(self.key(),"condbr",good,c.edge(commit),self.edge(t["error"],{"$error":err})))
            self.begin(commit)
            for i,part in enumerate(self.words(element,value)):
                self.native("storeSlot",*handle,word(i),part)
            self.native("commitSlot",*handle)
            self.finish(c.n(self.key(),"br",self.edge(t["ok"])))
        elif tag in ("vec.take","vec.remove","vec.remove.checked"):
            typ,value=self.values[t["source"]]
            el=self.types[typ]["element"]
            low,high=self.halves(self.invoke_on("resourceLength",value))
            upper,take=self.key(),self.key()
            low_zero=self.node("u32.eq",low,word(0))
            self.finish(c.n(self.key(),"condbr",low_zero,c.edge(upper),c.edge(take)))
            self.begin(upper)
            empty=self.node("u32.eq",high,word(0))
            self.finish(c.n(self.key(),"condbr",empty,self.edge(t["empty" if tag=="vec.remove.checked" else "error"]),c.edge(take)))
            self.begin(take)
            index=self.invoke_on("lastIndex",value)
            child=self.item(el,value,index)
            self.invoke_on("popSlot",value)
            if tag=="vec.remove.checked":
                self.finish_queue(t,self.queue(el,child,self.zero_id()))
            else:
                self.finish(c.n(self.key(),"br",self.edge(t["ok"],{"$value":child})))
        else:
            super().terminate(t)
