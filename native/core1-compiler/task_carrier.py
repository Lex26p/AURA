"""Lower checked task boundaries to ordinary W5 functions and one sealed Runtime ABI."""
from enum import IntEnum

from allocation_carrier import AllocationFunction, metadata_budget, operations, scalable_allocation
from carrier import Function, PAIR, binding, c, literal
from slice_carrier import word
from task_frontend import TAGS


class Op(IntEnum):
    STATUS=0
    EXTRA=1
    GROUP=2
    SPAWN=3
    JOIN=4
    RESULT=5
    CANCEL=6
    GROUP_DROP=7
    ARGUMENT=8
    PC=9
    LOAD=10
    STORE=11
    SUSPEND=12
    SIGNAL=13
    COMPLETE=14
    FAIL=15
    CHECK=16
    CHANNEL=17
    SEND=18
    RECEIVE=19
    CLOSE=20
    DESTROY=21
    MUTEX=22
    LOCK=23
    GET=24
    SET=25
    UNLOCK=26
    MUTEX_DROP=27
    AWAIT=28
    RESULT_AT=31
    INSPECT=35
    RELEASE_BUF=36


BINDINGS={"dispatch":"aura_r6_safe_r5","concurrent":"aura_r6","stackU8":"aura_r6_safe_stack",
          "stackU32":"aura_r6_safe_stack"}


def callback_ids(plan):
    names=sorted(f["id"] for f in plan["functions"] if "task" in f)
    return {name:i+1 for i,name in enumerate(names)}


def bridge_module(model):
    names={m["id"] for m in model["modules"]}
    name="R6Platform"
    while name in names:
        name+="X"
    return name


def interface(name,capacities):
    words=[c.param("a"+str(i),"U32") for i in range(6)]
    defs=[c.linear(k,words,"U32",[],c.ret(word(0))) for k in ("dispatch","concurrent")]
    for typ,size in capacities.items():
        ref=c.ref("write","r",{"array":size,"element":typ})
        params=[c.param("base",ref),c.param("length","U32"),c.param("width","U32")]
        defs.append(c.linear("stack"+typ,params,"U32",[],c.ret(word(0)),regions=["r"],
                             effects=[c.eff("Read","r"),c.eff("Write","r")]))
    return c.mod(name,defs,exports=BINDINGS)


def is_sum(typ):
    return isinstance(typ,dict) and "sum" in typ


def kind(typ,mode="value"):
    if mode=="mutex": return 7
    if mode=="channel": return 8
    if is_sum(typ): return 9
    if isinstance(typ,dict) and "buf" in typ:
        return (5 if mode=="share" else 3)+int(typ["buf"]=="U32")
    return {"U8":1,"U32":2}[typ]


class TaskFunction(AllocationFunction):
    def __init__(self,fn,functions,capacities,bridge,callbacks):
        super().__init__(fn,functions,capacities,bridge)
        self.callbacks=callbacks
        self.task=fn.get("task")
        self.task_results={}
        self.resumes={}
        if self.task:
            self.physical_params=[c.param("frame","U32")]
            self.frame=c.p("frame")
            self.values={}
        else:
            for param,physical in zip(fn["params"],self.physical_params,strict=True):
                if is_sum(param["type"]):
                    physical["type"]=PAIR

    def save_scope(self):
        return super().save_scope(),self.task_results.copy()

    def restore_scope(self,env):
        super().restore_scope(env[0])
        self.task_results=env[1]

    def task_op(self,code,*args):
        operands=[word(int(code)),*(self.arg(x) for x in args)]
        operands.extend([word(0)]*(6-len(operands)))
        return self.invoke(self.bridge+".concurrent",operands)

    def check_task(self,op=None):
        status=self.task_op(Op.STATUS)
        if op and "onError" in op:
            self.task_results[op["id"]]=status
        self.checked(status,(op or {}).get("onError"))

    def unpack(self,name,typ):
        if is_sum(typ):
            place=self.node("stack.place",PAIR)
            self.node("ref.store",place,self.values[name])
            tag=self.array_word(place,0)
            return self.array_word(place,1),tag
        return self.arg(name),word(0)

    def put(self,key,typ,value,extra=None):
        if is_sum(typ):
            value=self.node("array.make",PAIR,[extra,value])
        elif typ=="U8":
            value=self.narrow(value)
        elif isinstance(typ,dict) and "buf" in typ:
            self.elements[key]=typ["buf"]
            typ="U32"
        self.store(key,value,typ)

    def read_result(self,op,handle,code):
        value=self.task_op(code,handle)
        extra=self.task_op(Op.EXTRA) if is_sum(op["type"]) else None
        self.check_task(op)
        self.put(op["id"],op["type"],value,extra)

    def suspend(self,op):
        for i,slot in enumerate(op["spill"]):
            self.task_op(Op.STORE,self.frame,i,slot["id"])
            self.check_task()
        self.task_op(Op.SUSPEND,self.frame,op["pc"])
        self.check_task()
        self.finish(c.ret(word(0),self.key()))
        self.begin(self.resumes[op["pc"]])
        for i,slot in enumerate(op["spill"]):
            value=self.task_op(Op.LOAD,self.frame,i)
            self.check_task()
            self.put(slot["id"],slot["type"],value)

    def emit_operation(self,op):
        tag=op["op"]
        key,source=op.get("id"),op.get("source")
        if tag=="group.new":
            value=self.task_op(Op.GROUP,op["limit"])
            self.check_task(op)
            self.store(key,value)
        elif tag=="task.spawn":
            value,extra=self.unpack(op["arg"],op["type"])
            handle=self.task_op(Op.SPAWN,op["group"],self.callbacks[op["function"]],
                                kind(op["type"],op["capture"]),value,extra)
            self.check_task(op)
            self.store(key,handle)
        elif tag in ("group.joinAll","group.end","task.cancel","task.signal","channel.close","channel.end",
                     "mutex.lock","mutex.unlock","mutex.end"):
            code={"group.joinAll":Op.JOIN,"group.end":Op.GROUP_DROP,"task.cancel":Op.CANCEL,"task.signal":Op.SIGNAL,
                  "channel.close":Op.CLOSE,"channel.end":Op.DESTROY,"mutex.lock":Op.LOCK,
                  "mutex.unlock":Op.UNLOCK,"mutex.end":Op.MUTEX_DROP}[tag]
            self.task_op(code,source)
            self.check_task(op)
        elif tag=="group.at":
            handle=self.task_op(Op.RESULT_AT,source,op["index"])
            self.check_task(op)
            self.read_result(op,handle,Op.RESULT)
        elif tag in ("task.is","task.status","task.error"):
            if op.get("terminal",source not in self.task_results):
                self.task_op(Op.INSPECT,source)
                status=self.task_op(Op.STATUS)
            else:
                status=self.task_results[source]
            if tag=="task.is":
                value=self.bit(self.node("u32.eq",status,word(TAGS.index(op["variant"]))))
                self.store(key,value,"U8")
            elif tag=="task.status":
                self.store(key,status)
            else:
                self.store(key,self.task_op(Op.EXTRA))
        elif tag=="task.value": self.read_result(op,source,Op.RESULT)
        elif tag=="task.await":
            self.task_op(Op.AWAIT,source)
        elif tag=="async.await":
            self.suspend(op)
        elif tag=="task.fail":
            self.task_op(Op.FAIL,self.frame,op["code"])
        elif tag=="mutex.new":
            value=self.task_op(Op.MUTEX,op["value"])
            self.check_task(op)
            self.store(key,value)
        elif tag=="mutex.read":
            value=self.task_op(Op.GET,source)
            self.check_task(op)
            self.store(key,value)
        elif tag=="mutex.write":
            self.task_op(Op.SET,source,op["value"])
            self.check_task(op)
        elif tag=="channel.new":
            value=self.task_op(Op.CHANNEL,kind(op["type"]),op["capacity"])
            self.check_task(op)
            self.store(key,value)
        elif tag=="channel.send":
            value,extra=self.unpack(op["value"],op["type"])
            self.task_op(Op.SEND,source,value,extra)
            self.check_task(op)
        elif tag=="channel.receive": self.read_result(op,source,Op.RECEIVE)
        elif tag=="buf.free" and str(op.get("provider","")).startswith("@port:"):
            value=self.task_op(Op.RELEASE_BUF,source)
            status=self.task_op(Op.EXTRA)
            if "onError" in op:
                self.set_result(op,value,status)
            self.checked(status,op.get("onError"))
        elif tag=="construct":
            payload=word(0) if op["value"] is None else self.arg(op["value"])
            self.store(key,self.node("array.make",PAIR,[word(op["tag"]),payload]),op["type"])
        elif tag=="match":
            self.store(key,self.switch(op),op["result"])
        else:
            super().emit_operation(op)

    def body(self,body):
        for op in body["ops"]:
            self.emit_operation(op)
            if op["op"]=="task.fail":
                self.finish(c.ret(word(0),self.key()))
                return
        ret=body["ret"]
        if isinstance(ret,dict):
            yes,no=self.key(),self.key()
            test=self.node("u8.ne",self.values[ret["if"]],literal("U8",0))
            self.finish(c.n(self.key(),"condbr",test,c.edge(yes),c.edge(no)))
            saved=self.save_scope()
            self.begin(yes)
            self.body(ret["then"])
            self.restore_scope(saved)
            self.begin(no)
            self.body(ret["else"])
            return
        for op in body.get("cleanup",[]):
            self.emit_operation(op)
        for arr in reversed(self.arrays):
            self.exact(29,arr)
        if self.task:
            arg=self.f["params"][0]
            result=arg["type"] if self.task["returns"]=="capture" else self.f["result"]
            name=arg["id"] if self.task["returns"]=="capture" else ret
            value,extra=self.unpack(name,result)
            self.task_op(Op.COMPLETE,self.frame,value,kind(result),extra)
            self.finish(c.ret(word(0),self.key()))
        else:
            self.finish(c.ret(self.values[ret],self.key()))

    def emit(self):
        if self.task:
            arg=self.f["params"][0]
            value=self.task_op(Op.ARGUMENT,self.frame)
            extra=self.task_op(Op.EXTRA) if is_sum(arg["type"]) else None
            self.check_task()
            self.put(arg["id"],arg["type"],value,extra)
            for op in operations(self.f):
                if op["op"]=="async.await":
                    self.resumes[op["pc"]]=self.key()
            if self.resumes:
                pc=self.task_op(Op.PC,self.frame)
                for n,resume in self.resumes.items():
                    other=self.key()
                    test=self.node("u32.eq",pc,word(n))
                    self.finish(c.n(self.key(),"condbr",test,c.edge(resume),c.edge(other)))
                    self.begin(other)
                self.check(pc,"le",word(0),self.error())
        self.body(self.f)
        if self.fault:
            self.begin(self.fault)
            if self.task:
                # A callback returning without reporting its terminal outcome
                # or a suspension is cleaned up as RuntimeViolation.
                self.finish(c.ret(word(0),self.key()))
            else:
                self.rt(30)
                self.finish(c.ret(literal(self.f["result"],0),self.key()))
        typ="U32" if self.task else self.f["result"]
        fn=c.fn(self.f["id"].split(".")[1],self.physical_params,PAIR if is_sum(typ) else typ,self.blocks,
                regions=self.regions,effects=self.effects)
        fn["body"]["entry"]="entry"
        return fn


def encode(model,plan,*,function_type=TaskFunction,make_interface=interface,extra_roots=()):
    project=model["project"]["id"]
    funcs={f["id"]:f for f in plan["functions"]}
    # Both resource dialects use R5's physical parameter/region ABI for
    # synchronous calls. Worker entry points are reached only via SPAWN.
    signatures={key:{**fn,"dialect":"allocation"} if fn.get("dialect") in ("task","system") else fn
                for key,fn in funcs.items()}
    scalable=scalable_allocation(model)
    for root in {plan["entry"],*callback_ids(plan),*extra_roots}:
        metadata_budget(funcs,root,scalable)
    capacities={"U8":1,"U32":1}
    for fn in funcs.values():
        for op in operations(fn):
            if op["op"]=="array.new":
                typ=op["element"]
                capacities[typ]=max(capacities[typ],len(op["values"]))
    bridge=bridge_module(model)
    modules={bridge:make_interface(bridge,capacities)}
    imports={}
    for qid,fn in sorted(funcs.items()):
        module,name=qid.split(".")
        target=modules.setdefault(module,c.mod(module,[]))
        if fn.get("dialect")=="value" and "task" not in fn:
            definition=Function(fn).emit()
            calls={op["resolvedCallee"] for op in operations(fn) if op.get("lower")=="call"}
        else:
            emitter=function_type(fn,signatures,capacities,bridge,callback_ids(plan))
            emitter.scalable=scalable
            definition=emitter.emit()
            calls=emitter.imports
        imports.setdefault(module,set()).update(f for f in calls if f.split(".")[0]!=module)
        if fn["public"] or "task" in fn or qid in extra_roots:
            target["exports"].append({"id":"s."+name,"view":"api","target":name})
        else:
            definition["visibility"]="private"
        target["definitions"].append(definition)
    for mid,callees in sorted(imports.items()):
        for qid in sorted(callees):
            provider,name=qid.split(".")
            link=c.link(project,modules[provider],name)
            link["id"]=binding(qid)
            modules[mid]["imports"].append(link)
    owner,name=plan["entry"].split(".")
    return c.cj1.encode(c.package(project,list(modules.values()),entry=name,owner=owner))
