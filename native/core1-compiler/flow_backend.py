"""Lower an admitted Core1 flow graph to executable blocks in the existing W5 carrier."""
from carrier import Function, binding, c, literal


BRIDGE = "R9FlowPlatform"
# Each platform operation receives and returns machine words. Typed results and
# the branch that handles an invalid index belong to the application carrier.
BRIDGE_ABI = {
    "length": ("aura_r9_length",0), "target": ("aura_r9_target",0),
    "limit": ("aura_r9_limit",0), "read": ("aura_r9_read",1),
    "write": ("aura_r9_write",1), "fault": ("aura_r9_fault",0),
}
HOST_SOURCES = ("flow_backend.py","flow_link.py","allocation_link.py","carrier.py")


def word(value):
    return {"u32":value}


def names(plan):
    """Give each concrete body its own physical unit (including static witnesses).

    The client may supply the comparator while calling the library. Grouping
    bodies by source module would invent a cycle in the Mod/1 import graph.
    """
    ids=sorted(f["id"] for f in plan["functions"])
    return {key:("m"+str(i),"f"+str(i)) for i,key in enumerate(ids)}


def bridge(abi=BRIDGE_ABI):
    funcs=[c.linear(key,[c.param("a"+str(i),"U32") for i in range(arity)],"U32",[],c.ret(word(0)))
           for key,(_,arity) in abi.items()]
    return c.mod(BRIDGE,funcs,exports=abi)


class Emitter(Function):
    def __init__(self,fn,plan,symbols):
        super().__init__(fn)
        self.types=plan["types"]
        self.symbols=symbols
        self.module,self.name=symbols[fn["id"]]
        self.imports=set()
        self.blocks_by_id={b["id"]:b for b in fn["blocks"]}
        self.labels={key:"source"+str(i) for i,key in enumerate(self.blocks_by_id)}
        self.physical_params,self.formals=self.parameters(fn["params"])

    def physical(self,typ):
        if typ in ("U8","U32","Unit"): return typ
        return {"array":max(1,self.types[typ]["words"]),"element":"U32"}

    def parameters(self,params,label=None):
        physical=[]
        values={}
        for i,p in enumerate(params):
            name="a"+str(i)
            typ=p["type"]
            ref=None
            if typ!="Unit":
                physical.append(c.param(name,self.physical(typ)))
                ref=c.p(name) if label is None else c.bp(label,name)
            values[p["id"]]=(typ,ref)
        return physical,values

    def invoke(self,module,fn,args):
        key=self.key()
        remote=module!=self.module
        if remote:
            self.imports.add((module,fn))
        self.ops.append(c.call(key,binding(module+"."+fn) if remote else fn,*args,imported=remote))
        return c.v(key)

    def native(self,fn,*args):
        return self.invoke(BRIDGE,fn,args)

    def words(self,typ,value):
        if typ=="U32": return [value]
        if typ=="U8": return [self.node("u8.widen",value)]
        if typ=="Unit": return []
        place=self.node("stack.place",self.physical(typ))
        self.node("ref.store",place,value)
        return [self.array_word(place,i) for i in range(self.types[typ]["words"])]

    def from_words(self,typ,values):
        if typ=="Unit": return None
        if typ=="U32": return values[0]
        if typ=="U8": return self.narrow(values[0])
        count=self.types[typ]["words"]
        if len(values)!=count: raise ValueError("bad flow layout width for "+typ)
        return self.node("array.make",self.physical(typ),values or [word(0)])

    def cast_bit(self,condition):
        yes,no,done=self.key(),self.key(),self.key()
        self.finish(c.n(self.key(),"condbr",condition,c.edge(yes),c.edge(no)))
        for label,bit in ((yes,1),(no,0)):
            self.begin(label)
            self.finish(c.br(self.key(),done,{"u8":bit}))
        return self.join(done,"U8")

    def arithmetic(self,typ,operator,left,right,overflow=None):
        ok,err,done=self.key(),self.key(),self.key()
        value=self.node(typ.lower()+"."+operator+".checked",left,right)
        self.finish(c.n(self.key(),"matchResult",value,[
            {"tag":"Ok","edge":c.edge(ok)},{"tag":"Overflow","edge":c.edge(err if overflow is not None else self.error())}]))
        result=self.join(ok,typ)
        if overflow is None: return result
        self.finish(c.br(self.key(),done,result))
        self.begin(err)
        self.finish(c.br(self.key(),done,literal(typ,overflow)))
        return self.join(done,typ)

    def ref(self,name):
        return self.values[name][1]

    def operation(self,op):
        tag,typ=op["op"],op["type"]
        if tag=="const": return literal(typ,op["value"])
        if tag=="copy": return self.ref(op["value"])
        if tag in ("eq","lt","add"):
            operand,left=self.values[op["left"]]
            right=self.ref(op["right"])
            if tag=="add":
                return self.arithmetic(typ,"add",left,right,op["overflow"])
            return self.cast_bit(self.node(operand.lower()+"."+tag,left,right))
        if tag=="record":
            words=[]
            for value in op["fields"]:
                words.extend(self.words(*self.values[value]))
            return self.from_words(typ,words)
        if tag=="field":
            record,source=self.values[op["source"]]
            field=next(f for f in self.types[record]["fields"] if f["id"]==op["field"])
            start=field["offset"]
            words=self.words(record,source)
            return self.from_words(typ,words[start:start+self.types[typ]["words"]])
        if tag=="construct":
            variant=next(v for v in self.types[typ]["variants"] if v["id"]==op["variant"])
            payload=self.words(*self.values[op["value"]]) if op.get("value") is not None else []
            padding=self.types[typ]["words"]-1-len(payload)
            return self.from_words(typ,[word(variant["tag"]),*payload,*([word(0)]*padding)])
        if tag=="call":
            args=[self.ref(a) for a in op["args"] if self.values[a][0]!="Unit"]
            return self.invoke(*self.symbols[op["function"]],args)
        if tag=="input.range":
            return self.from_words(typ,[word(0),self.native("length")])
        if tag in ("input.target","input.limit"):
            return self.native(tag.split(".")[1])
        if tag=="range.len":
            return self.words(*self.values[op["source"]])[1]
        if tag=="output.word":
            self.native("write",self.ref(op["value"]))
            return None
        raise ValueError("unknown admitted flow instruction "+tag)

    def edge(self,target,special=None):
        values=[]
        if special is None: special={}
        for formal,actual in zip(self.blocks_by_id[target["block"]]["params"],target["args"],strict=True):
            if formal["type"]!="Unit":
                values.append(special[actual] if actual in special else self.ref(actual))
        return c.edge(self.labels[target["block"]],*values)

    def variant_branch(self,term):
        typ,src=self.values[term["source"]]
        words=self.words(typ,src)
        variants={v["id"]:v for v in self.types[typ]["variants"]}
        for arm in term["arms"]:
            variant=variants[arm["variant"]]
            target,after=self.key(),self.key()
            cond=self.node("u32.eq",words[0],word(variant["tag"]))
            self.finish(c.n(self.key(),"condbr",cond,c.edge(target),c.edge(after)))
            self.begin(target)
            payload={}
            if "$payload" in arm["to"]["args"]:
                ptype=variant["type"]
                payload["$payload"]=self.from_words(ptype,words[1:1+self.types[ptype]["words"]])
            self.finish(c.n(self.key(),"br",self.edge(arm["to"],payload)))
            self.begin(after)
        self.finish(c.br(self.key(),self.error()))

    def read(self,term):
        typ,src=self.values[term["source"]]
        base,length=self.words(typ,src)
        idx=self.ref(term["index"])
        normal=self.key()
        allow=self.node("u32.lt",idx,length)
        self.finish(c.n(self.key(),"condbr",allow,c.edge(normal),self.edge(term["error"])))
        self.begin(normal)
        elem=self.types[typ]["element"]
        count=self.types[elem]["words"]
        stride=idx if count==1 else self.arithmetic("U32","mul",idx,word(count))
        start=self.arithmetic("U32","add",base,stride)
        words=[]
        for i in range(count):
            absolute=start if not i else self.arithmetic("U32","add",start,word(i))
            words.append(self.native("read",absolute))
        item=self.from_words(elem,words)
        self.finish(c.n(self.key(),"br",self.edge(term["ok"],{"$value":item})))

    def terminate(self,term):
        tag=term["op"]
        if tag=="return":
            self.finish(c.ret(self.ref(term["value"]),self.key()) if self.f["result"]!="Unit" else c.unit(self.key()))
        elif tag=="jump":
            self.finish(c.n(self.key(),"br",self.edge(term["to"])))
        elif tag=="branch":
            cond=self.node("u8.ne",self.ref(term["condition"]),{"u8":0})
            self.finish(c.n(self.key(),"condbr",cond,self.edge(term["then"]),self.edge(term["else"])))
        elif tag=="match":
            self.variant_branch(term)
        elif tag=="read":
            self.read(term)
        else:
            raise ValueError("unknown admitted flow terminator "+tag)

    def emit(self):
        entry=self.blocks_by_id["entry"]
        ordered=[entry,*(b for b in self.f["blocks"] if b["id"]!="entry")]
        for block in ordered:
            label=self.labels[block["id"]]
            params,self.values=self.parameters(block["params"],label)
            self.begin(label,params)
            if block is entry: self.values.update(self.formals)
            for op in block["ops"]:
                self.values[op["id"]]=(op["type"],self.operation(op))
            self.terminate(block["term"])
        if self.fault:
            self.begin(self.fault)
            self.native("fault")
            self.finish(c.br(self.key(),self.fault))
        return c.fn(self.name,self.physical_params,self.physical(self.f["result"]),self.blocks)


def encode(model,plan):
    symbols=names(plan)
    owned=any(cap["id"]=="generic-ownership" for cap in model["project"]["requires"])
    if owned:
        from owned_backend import OwnedEmitter, Helpers, STORAGE_ABI
        helpers=Helpers(plan)
    modules={BRIDGE:bridge({**BRIDGE_ABI,**STORAGE_ABI} if owned else BRIDGE_ABI)}
    imports={}
    pid=model["project"]["id"]
    for fn in plan["functions"]:
        emitter=OwnedEmitter(fn,plan,symbols,helpers) if owned else Emitter(fn,plan,symbols)
        module=modules.setdefault(emitter.module,c.mod(emitter.module,[]))
        physical=emitter.emit()
        module["definitions"].append(physical)
        module["exports"].append({"id":"s."+emitter.name,"view":"api","target":emitter.name})
        imports.setdefault(emitter.module,set()).update(emitter.imports)
    if owned:
        library,deps=helpers.compile()
        if library["definitions"]:
            modules[library["id"]]=library
            imports[library["id"]]=deps
    for module,targets in imports.items():
        for owner,name in sorted(targets):
            edge=c.link(pid,modules[owner],name)
            edge["id"]=binding(owner+"."+name)
            modules[module]["imports"].append(edge)
    mid,fid=symbols[plan["entry"]]
    return c.cj1.encode(c.package(pid,list(modules.values()),entry=fid,owner=mid))
