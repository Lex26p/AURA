"""Serialize checked resource operations as typed Core0 calls to one sealed ABI unit."""
from carrier import Function, binding, c, literal
from frontend import Diagnostic
from slice_carrier import SliceFunction, word


BRIDGE_FUNCTIONS={"dispatch":"aura_r5","stackU8":"aura_r5_stack","stackU32":"aura_r5_stack"}
TAGS=("Ok","InsufficientCapacity","OutOfMemory","InvalidSize","InvalidAlignment","ProviderRefused",
      "PoolExhausted","ArenaExhausted","StaleResource","WrongProvider","BorrowConflict","Bounds",
      "SizeOverflow","LiveResources","ElementTypeMismatch")
WIDTH={"U8":1,"U32":4}


def bridge_module(model):
    names={m["id"] for m in model["modules"]}
    name="R5Platform"
    while name in names:
        name+="X"
    return name


def operations(body):
    for op in body["ops"]:
        yield op
        for edge in ("onBounds","onError"):
            if isinstance(op.get(edge),dict):
                yield from operations(op[edge])
    if isinstance(body["ret"],dict):
        for edge in ("then","else"):
            yield from operations(body["ret"][edge])


def backing(capacities, width):
    return {"array":capacities[width],"element":width}


def interface(module, capacities):
    # Companion W5 validates every call (including register/stack ABI) before
    # this isolated declaration object is replaced by the fixed Runtime unit.
    params=[c.param("a"+str(i),"U32") for i in range(6)]
    defs=[c.linear("dispatch",params,"U32",[],c.ret(word(0)))]
    for width in WIDTH:
        params=[c.param("base",c.ref("write","r",backing(capacities,width))),
                c.param("length","U32"),c.param("width","U32")]
        defs.append(c.linear("stack"+width,params,"U32",[],c.ret(word(0)),
                             regions=["r"],effects=[c.eff("Read","r"),c.eff("Write","r")]))
    return c.mod(module,defs,exports=BRIDGE_FUNCTIONS)


def scalable_allocation(model):
    return {"id":"scalable-allocation","version":1} in model["project"]["requires"]


def metadata_budget(functions,entry,scalable=False):
    """Bound implicit stack/loan descriptors and generation use, including repeated calls.

    This coarse upper bound counts both terminal alternatives. Dynamic metadata
    can fail; operations without a failure continuation retain the static proof.
    """
    memo={}
    def visit(fid,path):
        if fid in path:
            raise Diagnostic("ResourceLimit",{"definition":fid,"reason":"recursive allocation call graph has no finite descriptor budget"},"allocation","borrow")
        if fid in memo:
            return memo[fid]
        stacks=owners=views=tokens=0
        implicit_view=False
        for op in operations(functions[fid]):
            tag=op["op"]
            stacks+=tag=="array.new"
            owners+=tag in ("array.new","buf.new")
            views+=2 if tag=="slice.split" else int(tag in ("slice.borrow","slice.sub"))
            if tag in ("slice.split","slice.borrow","slice.sub") and "onBounds" not in op:
                implicit_view=True
            # Creating a buffer may need an owner and a separate allocation
            # identity; splitting consumes two IDs. Other operations use at most one.
            tokens+=2
            if tag=="call":
                target=op.get("resolvedCallee",op["function"])
                ts,tw,tv,tt,implicit=visit(target,path|{fid})
                stacks+=ts
                owners+=tw
                parameter_loan=any(isinstance(p["type"],dict) and "slice" in p["type"]
                                   for p in functions[target]["params"])
                views+=tv+int(parameter_loan)
                implicit_view|=implicit or parameter_loan
                tokens+=tt
        memo[fid]=stacks,owners,views,tokens,implicit_view
        return memo[fid]
    stacks,owners,views,tokens,implicit_view=visit(entry,set())
    if (stacks and owners>512) or (views>1024 and (implicit_view or not scalable)) or tokens>0xffffffff:
        raise Diagnostic("ResourceLimit",{"definition":entry,"ownerUpperBound":owners,"viewUpperBound":views,
                         "tokenUpperBound":tokens,"reason":"implicit descriptor capacity is not established"},
                         "allocation","borrow")


class AllocationFunction(SliceFunction):
    scalable=False
    def __init__(self,fn,functions,capacities,bridge):
        Function.__init__(self,fn)
        self.declarations=functions
        self.capacities=capacities
        self.bridge=bridge
        self.imports=set()
        self.widths={}
        self.elements={}
        self.results={}
        self.arrays=[]
        self.formal_slices=set()
        self.physical_params=[]
        self.regions=["r5Local"]
        self.effects=[]
        for p in fn["params"]:
            name,t=p["id"],p["type"]
            if isinstance(t,dict):
                self.elements[name]=t.get("buf",t.get("slice"))
                if "slice" in t:
                    self.formal_slices.add(name)
                t="U32"
            self.widths[name]=t
            self.physical_params.append(c.param(name,t))

    def save_scope(self):
        return (self.values.copy(),self.widths.copy(),self.elements.copy(),self.results.copy(),self.arrays.copy())

    def restore_scope(self,env):
        self.values,self.widths,self.elements,self.results,self.arrays=env

    def arg(self,x):
        if type(x) is int:
            return word(x)
        if isinstance(x,dict):
            return x
        v=self.values[x]
        return self.node("u8.widen",v) if self.widths[x]=="U8" else v

    def invoke(self,callee,args,regions=()):
        current=self.f["id"].split(".")[0]
        mid,name=callee.split(".")
        imported=mid!=current
        if imported:
            self.imports.add(callee)
        key=self.key()
        self.ops.append(c.call(key,binding(callee) if imported else name,*args,regions=regions,imported=imported))
        return c.v(key)

    def rt(self,code,*args):
        words=[word(code),*(self.arg(x) for x in args)]
        words.extend([word(0)]*(6-len(words)))
        return self.invoke(self.bridge+".dispatch",words)

    def exact(self,code,*args):
        value=self.rt(code,*args)
        self.checked(self.rt(0))
        return value

    def store(self,key,value,width="U32"):
        self.values[key],self.widths[key]=value,width

    def set_result(self,op,value,status):
        self.results[op["id"]]=(value,status,op.get("resultType",{}).get("ok","Unit"))

    def fail_target(self,target):
        label=self.key()
        saved=self.save_scope()
        current=self.block,self.params,self.ops
        self.begin(label)
        if isinstance(target,dict):
            self.body(target)
        else:
            raise ValueError("allocation failure continuation must include checked cleanup")
        self.block,self.params,self.ops=current
        self.restore_scope(saved)
        return label

    def checked(self,status,target=None):
        ok,fail=self.key(),self.error() if target is None else self.fail_target(target)
        test=self.node("u32.eq",status,word(0))
        self.finish(c.n(self.key(),"condbr",test,c.edge(ok),c.edge(fail)))
        self.begin(ok)

    def conditional_value(self,status,v,typ,fallback):
        ok,failed,done=self.key(),self.key(),self.key()
        test=self.node("u32.eq",status,word(0))
        self.finish(c.n(self.key(),"condbr",test,c.edge(ok),c.edge(failed)))
        self.begin(ok)
        value=self.narrow(v) if typ=="U8" else v
        self.finish(c.br(self.key(),done,value))
        self.begin(failed)
        self.finish(c.br(self.key(),done,literal(typ,fallback)))
        return self.join(done,typ)

    def result_match(self,op):
        value,status,_=self.results[op["source"]]
        tags={r["variant"]:r["runtimeTag"] for r in op["sumLayout"]}
        done=self.key()
        result=op["result"]
        for arm in op["arms"]:
            hit,miss=self.key(),self.key()
            eq=self.node("u32.eq",status,word(tags[arm["variant"]]))
            self.finish(c.n(self.key(),"condbr",eq,c.edge(hit),c.edge(miss)))
            self.begin(hit)
            if arm["yield"]=="const":
                arm_value=literal(result,arm["value"])
            else:
                arm_value=self.narrow(value) if result=="U8" else value
            self.finish(c.br(self.key(),done,arm_value))
            self.begin(miss)
        self.finish(c.br(self.key(),self.error()))
        self.store(op["id"],self.join(done,result),result)

    def stack_array(self,op):
        typ=op["element"]
        physical=backing(self.capacities,typ)
        place=self.node("stack.place",physical)
        init=[literal(typ,v) for v in op["values"]]
        size=len(init)
        init.extend([literal(typ,0)]*(physical["array"]-size))
        self.node("ref.store",place,self.node("array.make",physical,init))
        ref=self.node("borrow.write",place)
        handle=self.invoke(self.bridge+".stack"+typ,[ref,word(size),word(WIDTH[typ])],[("r","r5Local")])
        self.node("borrow.end",ref)
        self.checked(self.rt(0))
        self.store(op["id"],handle)
        self.elements[op["id"]]=typ
        self.arrays.append(op["id"])

    def call_app(self,op):
        target=self.declarations[op["function"]]
        params=target["params"]
        temp=None
        args=[]
        if params:
            typ=params[0]["type"]
            key=op["arg"]
            if isinstance(typ,dict) and "slice" in typ:
                length=self.exact(25,key)
                temp=self.exact(21,key,0,length,int(typ["mode"]=="mut"))
                args=[temp]
            else:
                args=[self.values[key]]
        regions=[("r5Local","r5Local")] if target.get("dialect")=="allocation" else []
        result=self.invoke(op["function"],args,regions)
        if temp is not None:
            self.exact(24,temp)
        self.store(op["id"],result,target["result"])

    def emit_operation(self,op):
        tag=op["op"]
        key,src=op.get("id"),op.get("source")
        if tag=="array.new":
            self.stack_array(op)
        elif tag=="call":
            self.call_app(op)
        elif tag in ("provider.new","buf.new"):
            if tag=="provider.new":
                kind=op["kind"]
                code={"heap":1,"pool":31 if self.scalable else 2,"arena":3}[kind]
                args=([op["slots"],op["bytes"]] if kind=="pool" else [op.get("bytes",0)])
            else:
                elem=op["element"]
                code,args=7,[op["provider"],WIDTH[elem],op["capacity"],op.get("alignment",WIDTH[elem])]
            value=self.rt(code,*args)
            status=self.rt(0)
            self.set_result(op,value,status)
            self.checked(status,op["onError"])
            self.store(key,value)
            if tag=="buf.new":
                self.elements[key]=elem
        elif tag in ("buf.read","buf.write","buf.push","buf.pop","buf.reserve","provider.probe","provider.reset"):
            code,fields={"buf.read":(11,["index"]),"buf.write":(12,["index","value"]),
                         "buf.push":(13,["value"]),"buf.pop":(14,[]),"buf.reserve":(15,["capacity"]),
                         "provider.probe":(19,["token"]),"provider.reset":(4,[])}[tag]
            value=self.rt(code,src,*(op[f] for f in fields))
            self.set_result(op,value,self.rt(0))
        elif tag in ("result.is","result.value","result.match"):
            value,status,payload=self.results[src]
            if tag=="result.is":
                self.store(key,self.bit(self.node("u32.eq",status,word(TAGS.index(op["variant"])))),"U8")
            elif tag=="result.value":
                self.store(key,self.conditional_value(status,value,payload,op["onError"]),payload)
            else:
                self.result_match(op)
        elif tag in ("buf.len","buf.capacity","buf.empty","buf.identity","provider.used","slice.len","slice.empty"):
            code={"buf.len":8,"buf.capacity":9,"buf.empty":10,"buf.identity":18,"provider.used":6,
                  "slice.len":25,"slice.empty":26}[tag]
            val=self.rt(code,src)
            status=self.rt(0)
            if "onError" in op:
                self.set_result(op,val,status)
            self.checked(status,op.get("onError"))
            if tag.endswith(".empty"):
                self.store(key,self.narrow(val),"U8")
            else:
                self.store(key,val)
        elif tag=="buf.move":
            val=self.rt(17,src)
            status=self.rt(0)
            self.set_result(op,val,status)
            self.checked(status,op.get("onError"))
            self.store(key,val)
            self.elements[key]=self.elements[src]
        elif tag in ("buf.free","provider.close"):
            val=self.rt(16,src,op["provider"]) if tag=="buf.free" else self.rt(5,src)
            status=self.rt(0)
            if "onError" in op:
                self.set_result(op,val,status)
            self.checked(status,op.get("onError"))
        elif tag in ("slice.borrow","slice.sub","slice.split"):
            if tag=="slice.split":
                left=self.rt(22,src,op["mid"])
                right=self.rt(23)
                self.checked(self.rt(0),op.get("onBounds"))
                for child,v in ((op["left"],left),(op["right"],right)):
                    self.store(child,v)
                    self.elements[child]=self.elements[src]
            else:
                handle=self.rt(20 if tag=="slice.borrow" else 21,src,op["start"],op["end"],int(op["mode"]=="mut"))
                self.checked(self.rt(0),op.get("onBounds"))
                self.store(key,handle)
                self.elements[key]=self.elements[src]
        elif tag=="loan.end":
            if src not in self.formal_slices:
                self.exact(24,src)
        elif tag in ("slice.read","slice.write","array.read","array.write"):
            code={"slice.read":27,"slice.write":28,"array.read":11,"array.write":12}[tag]
            write=tag.endswith(".write")
            args=[src,op["index"]]+([op["value"]] if write else [])
            value=self.rt(code,*args)
            typ="U8" if write else self.elements[src]
            if "onBounds" in op:
                val=self.conditional_value(self.rt(0),value,typ,op["onBounds"])
            else:
                self.checked(self.rt(0))
                val=self.narrow(value) if typ=="U8" else value
            self.store(key,val,typ)
        elif tag=="bound.add":
            failed=self.fail_target(op["onBounds"]) if "onBounds" in op else self.error()
            self.store(key,self.math("add",self.arg(op["left"]),self.arg(op["right"]),failed))
        else:
            super().emit_operation(op)

    def body(self,body):
        for op in body["ops"]:
            self.emit_operation(op)
        ret=body["ret"]
        if isinstance(ret,str):
            value=self.values[ret]
            for op in body.get("cleanup",[]):
                self.emit_operation(op)
            for arr in reversed(self.arrays):
                self.exact(29,arr)
            self.finish(c.ret(value,self.key()))
            return
        yes,no=self.key(),self.key()
        test=self.node("u8.ne",self.values[ret["if"]],literal("U8",0))
        self.finish(c.n(self.key(),"condbr",test,c.edge(yes),c.edge(no)))
        saved=self.save_scope()
        self.begin(yes)
        self.body(ret["then"])
        self.restore_scope(saved)
        self.begin(no)
        self.body(ret["else"])

    def emit(self):
        self.body(self.f)
        if self.fault:
            self.begin(self.fault)
            self.rt(30)
            self.finish(c.ret(literal(self.f["result"],0),self.key()))
        fn=c.fn(self.f["id"].split(".")[1],self.physical_params,self.f["result"],self.blocks,
                regions=self.regions,effects=self.effects)
        fn["body"]["entry"]="entry"
        return fn


def encode(model,plan):
    project=model["project"]["id"]
    functions={f["id"]:f for f in plan["functions"]}
    scalable=scalable_allocation(model)
    metadata_budget(functions,plan["entry"],scalable)
    capacities={"U8":1,"U32":1}
    for f in functions.values():
        for op in operations(f):
            if op["op"]=="array.new":
                elem=op["element"]
                capacities[elem]=max(capacities[elem],len(op["values"]))
    bridge=bridge_module(model)
    modules={bridge:interface(bridge,capacities)}
    imports={}
    for qid,fn in sorted(functions.items()):
        module,name=qid.split(".")
        target=modules.setdefault(module,c.mod(module,[]))
        if fn.get("dialect")=="value":
            definition=Function(fn).emit()
            calls={op["resolvedCallee"] for op in operations(fn) if op.get("lower")=="call"}
        else:
            emitter=AllocationFunction(fn,functions,capacities,bridge)
            emitter.scalable=scalable
            definition=emitter.emit()
            calls=emitter.imports
        imports.setdefault(module,set()).update(x for x in calls if x.split(".")[0]!=module)
        if fn["public"]:
            target["exports"].append({"id":"s."+name,"view":"api","target":name})
        else:
            definition["visibility"]="private"
        target["definitions"].append(definition)
    for module,callees in sorted(imports.items()):
        for qid in sorted(callees):
            owner,name=qid.split(".")
            link=c.link(project,modules[owner],name)
            link["id"]=binding(qid)
            modules[module]["imports"].append(link)
    module,name=plan["entry"].split(".")
    return c.cj1.encode(c.package(project,list(modules.values()),entry=name,owner=module))
