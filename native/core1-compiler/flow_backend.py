"""Lower an admitted Core1 flow graph to executable blocks in the existing W5 carrier."""
from carrier import Function, binding, c, literal
from flow_types import INTEGER_BITS, WIDE


BRIDGE = "R9FlowPlatform"
# Each platform operation receives and returns machine words. Typed results and
# the branch that handles an invalid index belong to the application carrier.
BRIDGE_ABI = {
    "length": ("aura_r9_length",0), "target": ("aura_r9_target",0),
    "limit": ("aura_r9_limit",0), "read": ("aura_r9_read",1),
    "write": ("aura_r9_write",1), "fault": ("aura_r9_fault",0),
}
SIZE_ABI={name:("aura_r10_"+symbol,argc) for name,symbol,argc in (
    ("lengthLow","length_low",0),("lengthHigh","length_high",0),
    ("limitLow","limit_low",0),("limitHigh","limit_high",0),("readWide","read",2),("targetWide","target",0),
    ("wideLow","arith_low",5),("wideHigh","arith_high",5),("wideOverflow","arith_overflow",5),
    ("wideCompare","compare",5))}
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


def platform_abi(model):
    features={cap["id"] for cap in model["project"]["requires"]}
    abi=dict(BRIDGE_ABI)
    if "target-sizes" in features: abi.update(SIZE_ABI)
    if "generic-ownership" in features:
        from owned_backend import STORAGE_ABI
        abi.update(STORAGE_ABI)
    if "resource-results" in features:
        from resource_backend import RESOURCE_ABI
        abi.update(RESOURCE_ABI)
    return abi


def bridge(abi=BRIDGE_ABI):
    funcs=[]
    for key,signature in abi.items():
        _,arity,*result_words=signature
        params=[c.param("a"+str(i),"U32") for i in range(arity)]
        if result_words:
            result={"array":result_words[0],"element":"U32"}
            seed=c.n("seed","array.make",result,[word(0)]*result_words[0])
            funcs.append(c.linear(key,params,result,[seed],c.ret(c.v("seed"))))
        else:
            funcs.append(c.linear(key,params,"U32",[],c.ret(word(0))))
    return c.mod(BRIDGE,funcs,exports=abi)


class Emitter(Function):
    def __init__(self,fn,plan,symbols):
        super().__init__(fn)
        self.types=plan["types"]
        self.wide_input=plan.get("inputWire")=="wide/1"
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

    def integer_literal(self,typ,value):
        if typ in WIDE:
            return self.from_words(typ,[word(value & 0xffffffff),word(value >> 32)])
        return literal(typ,value)

    def lanes(self,name):
        typ,value=self.values[name]
        words=self.words(typ,value)
        return words if typ in WIDE else [words[0],word(0)]

    def sized_value(self,typ,parts):
        return self.from_words(typ,parts if typ in WIDE else parts[:1])

    def wide_parts(self,operator,left,right):
        return [word(int(operator=="mul")),*left,*right]

    def wide_result(self,typ,args):
        return self.from_words(typ,[self.native("wideLow",*args),self.native("wideHigh",*args)])

    def on_valid_size(self,args,error):
        over=self.native("wideOverflow",*args)
        yes=self.key()
        self.finish(c.n(self.key(),"condbr",self.node("u32.eq",over,word(0)),c.edge(yes),error))
        self.begin(yes)

    def size_term(self,t):
        converting=t["op"]=="size.convert"
        error=self.from_words("SizeError",[word(int(converting))])
        failed=self.edge(t["error"],{"$error":error})
        if converting:
            typ=t["type"]
            parts=self.lanes(t["source"])
            limit=(1<<INTEGER_BITS[typ])-1
            too_large=self.native("wideCompare",word(1),word(limit & 0xffffffff),word(limit >> 32),*parts)
            yes=self.key()
            self.finish(c.n(self.key(),"condbr",self.node("u32.eq",too_large,word(0)),c.edge(yes),failed))
            self.begin(yes)
            value=self.sized_value(typ,parts)
        else:
            typ=self.values[t["left"]][0]
            args=self.wide_parts(t["op"].split(".")[1],self.lanes(t["left"]),self.lanes(t["right"]))
            self.on_valid_size(args,failed)
            value=self.wide_result(typ,args)
        self.finish(c.n(self.key(),"br",self.edge(t["ok"],{"$value":value})))

    def operation(self,op):
        tag,typ=op["op"],op["type"]
        if tag=="const": return self.integer_literal(typ,op["value"])
        if tag=="copy": return self.ref(op["value"])
        if tag=="size.widen": return self.sized_value(typ,self.lanes(op["value"]))
        if tag in ("eq","lt","add"):
            operand,left=self.values[op["left"]]
            right=self.ref(op["right"])
            if operand in WIDE:
                lhs,rhs=self.lanes(op["left"]),self.lanes(op["right"])
                if tag!="add":
                    return self.narrow(self.native("wideCompare",word(int(tag=="lt")),*lhs,*rhs))
                args=self.wide_parts("add",lhs,rhs)
                overflow,done=self.key(),self.key()
                self.on_valid_size(args,c.edge(overflow))
                self.finish(c.br(self.key(),done,self.wide_result(typ,args)))
                self.begin(overflow)
                self.finish(c.br(self.key(),done,self.integer_literal(typ,op["overflow"])))
                return self.join(done,self.physical(typ))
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
        if tag=="input.size.range":
            return self.from_words(typ,[word(0),word(0),self.native("lengthLow"),self.native("lengthHigh")])
        if tag=="input.size.limit":
            return self.from_words(typ,[self.native("limitLow"),self.native("limitHigh")])
        if tag in ("input.target","input.limit"):
            if tag=="input.target" and self.wide_input: return self.native("targetWide")
            return self.native(tag.split(".")[1])
        if tag=="range.len":
            length=self.words(*self.values[op["source"]])
            return self.from_words(typ,length[len(length)//2:])
        if tag=="output.word":
            self.native("write",self.ref(op["value"]))
            return None
        if tag=="output.wide":
            for part in self.lanes(op["value"]): self.native("write",part)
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
        if self.types[typ].get("index")=="USize":
            self.read_wide(term,typ,src)
            return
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

    def read_wide(self,term,typ,src):
        bl,bh,ll,lh=self.words(typ,src)
        index=self.lanes(term["index"])
        failed=self.edge(term["error"])
        valid=self.key()
        allow=self.native("wideCompare",word(1),*index,ll,lh)
        self.finish(c.n(self.key(),"condbr",self.node("u32.ne",allow,word(0)),c.edge(valid),failed))
        self.begin(valid)
        elem=self.types[typ]["element"]
        width=self.types[elem]["words"]
        if width!=1:
            args=self.wide_parts("mul",index,[word(width),word(0)])
            self.on_valid_size(args,failed)
            index=[self.native("wideLow",*args),self.native("wideHigh",*args)]
        offset=self.wide_parts("add",[bl,bh],index)
        self.on_valid_size(offset,failed)
        address=[self.native("wideLow",*offset),self.native("wideHigh",*offset)]
        words=[]
        for i in range(width):
            if i:
                args=self.wide_parts("add",address,[word(1),word(0)])
                self.on_valid_size(args,failed)
                address=[self.native("wideLow",*args),self.native("wideHigh",*args)]
            words.append(self.native("readWide",*address))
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
        elif tag in ("size.add","size.mul","size.convert"):
            self.size_term(term)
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
        from owned_backend import OwnedEmitter, Helpers
        if {"id":"resource-results","version":1} in model["project"]["requires"]:
            from resource_backend import ResourceEmitter as OwnedEmitter, Resources as Helpers
        helpers=Helpers(plan)
    modules={BRIDGE:bridge(platform_abi(model))}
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
