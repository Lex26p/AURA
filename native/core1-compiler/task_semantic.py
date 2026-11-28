"""Path-sensitive R6 task, transfer, synchronization and suspension obligations."""
from copy import deepcopy
from dataclasses import dataclass, field

import allocation_semantic as alloc
from frontend import Diagnostic
from generic_semantic import SCALARS, module_of, nominal, show
import slice_semantic as slices
from task_frontend import FORMS, inspect
from task_wire import TaskPolicy
import wire


HOST_SOURCES = (*alloc.HOST_SOURCES,"task_wire.py","task_frontend.py","task_semantic.py")


def reject(code, detail, reason):
    raise Diagnostic(code,{**detail,"reason":reason},"concurrency","frontend")


def external(typ):
    if isinstance(typ,tuple) and typ[0]=="messageBuf":
        return {"buf":show(typ[1])}
    return show(typ) if nominal(typ) else alloc.external_type(typ)


def message_buf(typ):
    return isinstance(typ,tuple) and typ[0]=="messageBuf"


@dataclass
class Group:
    tasks: list = field(default_factory=list)
    joined: bool = False
    ended: bool = False


@dataclass
class Task:
    group: str
    source: str
    capture: str
    result: object
    provider: object
    asynchronous: bool
    waited: bool = False
    taken: bool = False


@dataclass
class Channel:
    element: object
    provider: object
    formal: bool = False
    closed: bool = False
    ended: bool = False


@dataclass
class Mutex:
    formal: bool = False
    held: bool = False
    ended: bool = False


@dataclass
class Frame(alloc.Frame):
    groups: dict = field(default_factory=dict)
    tasks: dict = field(default_factory=dict)
    channels: dict = field(default_factory=dict)
    mutexes: dict = field(default_factory=dict)
    sums: dict = field(default_factory=dict)
    transferred: dict = field(default_factory=dict)
    failed: set = field(default_factory=set)
    unwinding: bool = False


class TaskProgram(alloc.AllocationProgram):
    read_structure=staticmethod(inspect)
    dialect="task"

    def __init__(self,model,image):
        self.policy=TaskPolicy(image)
        self.features={cap["id"] for cap in model["project"]["requires"]}
        self.parent_only={}
        self.sum_layouts={}
        super().__init__(model,image)

    @staticmethod
    def extended_function(f):
        return ("task" in f or any(op["op"] in FORMS for op in f["ops"])
                or alloc.AllocationProgram.extended_function(f))

    def checker(self,*args):
        return TaskFunction(self,*args)

    def parent_effect(self,callee):
        """Compute the transitive orchestration effect, including error continuations."""
        if callee in self.parent_only:
            return self.parent_only[callee]
        seen=set()
        work=[callee]
        while work:
            fn=work.pop()
            if fn in seen or fn not in self.functions:
                continue
            seen.add(fn)
            blocks=[self.functions[fn]]
            while blocks:
                body=blocks.pop()
                if isinstance(body["ret"],dict):
                    blocks.extend(body["ret"][side] for side in ("then","else"))
                for op in body["ops"]:
                    tag=op["op"]
                    if parent_operation(tag):
                        self.parent_only[callee]=(fn,op["id"])
                        return self.parent_only[callee]
                    if tag=="call":
                        work.append(op["function"])
                    blocks.extend(op[edge] for edge in ("onError","onBounds") if isinstance(op.get(edge),dict))
        self.parent_only[callee]=None
        return None


def parent_operation(tag):
    return tag.startswith("group.") or tag in ("task.spawn","task.cancel","task.signal","task.await",
                                               "channel.new","mutex.new","channel.end","mutex.end","channel.close")


class TaskFunction(alloc.AllocationFunction):
    frame_type=Frame
    export_type=staticmethod(external)

    def __init__(self,*args):
        super().__init__(*args)
        self.contract=self.p.functions[self.qid].get("task")
        self.suspensions={}
        self.used_sums=set()

    def feature(self,cap,detail):
        if cap not in self.p.features:
            reject("MissingCapability",dict(detail,capability=cap),"operation requires "+cap+"/1")

    def run(self):
        spec=self.contract
        if spec:
            detail={"definition":self.qid,"task":self.qid}
            self.feature("tasks",detail)
            if spec["kind"]=="async":
                self.feature("async",detail)
            if len(self.signature)!=1 or self.qid==self.p.entry or self.p.params[self.key]:
                reject("InvalidTaskContract",detail,"a worker requires one concrete capture and a parent registration")
            name,typ=self.signature[0]
            mode=spec["capture"]
            if spec["returns"]=="capture" and not (mode=="move" and alloc.buffer_type(typ)):
                reject("InvalidTaskContract",detail,"only an owning Buf capture can be returned via the owner slot")
            if mode in ("mutex","channel") and typ!="U32":
                reject("InvalidTaskContract",detail,"protected capability parameters use the U32 handle ABI")
            if mode=="channel":
                self.feature("channels",detail)
                elem=self.message_type(spec["element"],detail)
                if not message_buf(elem):
                    self.witness(elem,"value",None,Frame(),detail)
            if alloc.buffer_type(typ) and (mode,typ[3]) not in (("move","mut"),("share","read")):
                reject("InvalidTaskContract",dict(detail,resource=name),"Buf capture requires a matching view permission")
            if mode not in ("mutex","channel") and not alloc.buffer_type(typ):
                base="slice" if slices.view_type(typ) else typ
                self.witness(base,mode,None,Frame(),detail)
        out=super().run()
        if spec:
            out["task"]=dict(spec)
        out["transportTypes"]=[self.p.sum_layouts[qid] for qid in sorted(self.used_sums)]
        return out

    def bind_parameter(self,s,key,typ):
        mode=self.contract and self.contract["capture"]
        if mode=="channel":
            elem=self.message_type(self.contract["element"],{"definition":self.qid})
            s.channels[key]=Channel(elem,"@port:"+key if message_buf(elem) else None,True)
        elif mode=="mutex":
            s.mutexes[key]=Mutex(True)
        elif nominal(typ):
            s.sums[key]=typ
        else:
            super().bind_parameter(s,key,typ)

    def message_type(self,raw,d):
        if isinstance(raw,dict) and "buf" in raw:
            typ=self.term(raw["buf"])
            if typ not in SCALARS:
                reject("SendConstraintViolation",d,"a transported Buf requires a concrete scalar element")
            return ("messageBuf",typ)
        return self.term(raw)

    def sum_supported(self,typ):
        return (nominal(typ) and not typ[3] and
                all(t in (*SCALARS,"Unit") for t in self.p.variants[typ[1]].values()))

    def sum_layout(self,typ,d):
        """Keep the native closed-sums layout in SIR even for a task-only unit."""
        qid=typ[1]
        if qid not in self.p.sum_layouts:
            decl={"id":qid,"version":typ[2],"variants":[{"id":k,"payload":v}
                  for k,v in self.p.variants[qid].items()]}
            entry=self.sum_probe_entry()
            verdict=wire.analyze(self.p.image,[decl],[entry],entry["id"])
            if verdict["status"]!="Accepted":
                reject(verdict["code"],d,"closed-sums/1 rejected the transported layout")
            self.p.sum_layouts[qid]=verdict["types"][0]
        self.used_sums.add(qid)
        return self.p.sum_layouts[qid]

    @staticmethod
    def sum_probe_entry():
        return {"id":"Check.entry","params":[],"result":"U8","ops":[
                {"op":"const","id":"z","type":"U8","value":0}],"ret":"z"}

    def witness(self,typ,mode,provider,s,d):
        if message_buf(typ):
            kind=s.providers[provider].kind+"Buf" if provider in s.providers and typ[1] in SCALARS else "other"
        elif typ in SCALARS or typ in ("channel","mutex","slice"):
            kind=typ
        else:
            kind="sum" if self.sum_supported(typ) else "other"
        if not self.p.policy.capture(kind,mode):
            code="SyncConstraintViolation" if mode=="share" else "SendConstraintViolation"
            reject(code,dict(d,capture=mode,kind=kind,provider=provider),"no sealed witness for this transfer")
        if kind=="sum":
            self.sum_layout(typ,d)
        return {"interface":"tasks.Sync" if mode in ("share","mutex","channel") else "tasks.Send",
                "version":1,"kind":kind,"type":external(typ)}

    def usable(self,s,key,d):
        if key in s.transferred:
            reject("UseAfterMove",dict(d,resource=key,**s.transferred[key]),"ownership moved on the successful edge")

    def scalar(self,s,key,d):
        self.usable(s,key,d)
        if key in s.tasks or key in s.groups:
            reject("TaskEscape",dict(d,resource=key,group=s.tasks[key].group if key in s.tasks else key),
                   "a scoped handle cannot be returned or used as ordinary data")
        if key in s.channels or key in s.mutexes or key in s.sums or key in s.failed:
            reject("ResourceTypeMismatch",dict(d,resource=key),"this value requires its typed operation")
        return super().scalar(s,key,d)

    def call(self,op,s,d):
        if self.p.functions.get(op["function"],{}).get("task"):
            reject("TaskRequiresSpawn",dict(d,task=op["function"]),"worker entry requires a registered frame")
        if any(m.held for m in s.mutexes.values()):
            reject("MutexMisuse",d,"synchronous calls inside a protected region lack a lock-effect contract")
        if self.contract:
            effect=self.p.parent_effect(op["function"])
            if effect:
                reject("TaskScope",dict(d,task=self.qid,callee=effect[0],effect=effect[1]),
                       "a worker cannot invoke parent operations through a synchronous call")
        return super().call(op,s,d)

    def captures(self,s,resource):
        return [(k,t) for k,t in s.tasks.items() if t.source==resource and not s.groups[t.group].joined]

    def buf_access(self,s,source,action,d,provider=None):
        self.usable(s,source,d)
        for key,t in self.captures(s,source):
            if t.capture=="share" and action not in ("share","observe"):
                reject("CaptureConflict",dict(d,task=key,group=t.group,resource=source),
                       "shared read capture is live through Join All")
        return super().buf_access(s,source,action,d,provider)

    def provider(self,s,key,d,closing=False):
        if closing:
            for task,t in s.tasks.items():
                if t.provider==key and not s.groups[t.group].ended:
                    reject("LiveResources",dict(d,task=task,group=t.group,resource=key),"task group retains the provider")
            for name,ch in s.channels.items():
                if ch.provider==key and not ch.ended:
                    reject("LiveResources",dict(d,channel=name,resource=key),"channel retains the provider")
        return super().provider(s,key,d,closing)

    def handle_exit(self,target,s,d):
        branch=deepcopy(s)
        branch.unwinding=True
        return super().handle_exit(target,branch,d)

    def error_edge(self,op,s,d):
        branch=deepcopy(s)
        branch.failed.add(op["id"])
        op["onError"]=self.handle_exit(op["onError"],branch,dict(d,path=d["path"]+[op["id"]+".Error"]))

    def ensure_exit(self,s,d):
        if not s.unwinding:
            for name,m in s.mutexes.items():
                if m.held:
                    reject("MutexMisuse",dict(d,resource=name),"a lock is still held at return")
            for key,g in s.groups.items():
                if g.tasks and not g.joined:
                    reject("UnjoinedTaskGroup",dict(d,group=key,task=g.tasks[0]),"normal return requires Join All")
        super().ensure_exit(s,d)

    def cleanup(self,s):
        ops=[]
        def emit(tag,source):
            ops.append({"op":tag,"source":source})
        for key,m in reversed(s.mutexes.items()):
            if m.held:
                emit("mutex.unlock",key)
        for name,g in reversed(s.groups.items()):
            if g.ended:
                continue
            if not g.joined:
                for task in g.tasks:
                    emit("task.cancel",task)
                emit("group.joinAll",name)
            emit("group.end",name)
        for key,ch in reversed(s.channels.items()):
            if not ch.formal and not ch.ended:
                emit("channel.end",key)
        for key,m in reversed(s.mutexes.items()):
            if not m.formal and not m.ended:
                emit("mutex.end",key)
        return ops+super().cleanup(s)

    def group(self,s,key,d):
        g=s.groups.get(key)
        if not g or g.ended:
            reject("InvalidGroup",dict(d,group=key),"group is outside its live scope")
        return g

    def task(self,s,key,d,terminal=False):
        t=s.tasks.get(key)
        if not t:
            reject("InvalidTask",dict(d,task=key),"task requires a successful registration")
        g=self.group(s,t.group,dict(d,task=key))
        if terminal and not (t.waited or g.joined):
            reject("PendingTask",dict(d,task=key,group=t.group),"outcome requires await or Join All")
        return t

    def source_type(self,s,source,d):
        self.usable(s,source,d)
        if source in s.buffers:
            b=s.buffers[source]
            return ("messageBuf",b.element),b.provider
        for table,kind in ((s.mutexes,"mutex"),(s.channels,"channel"),(s.loans,"slice")):
            if source in table:
                return kind,None
        if source in s.sums:
            return s.sums[source],None
        if source in s.values:
            return s.values[source][0],None
        return "other",None

    def spawn(self,op,s,d):
        key,group,source,callee=(op[k] for k in ("id","group","arg","function"))
        g=self.group(s,group,d)
        d=dict(d,task=key,group=group,resource=source)
        if g.joined:
            reject("ClosedGroup",d,"Join All seals registration")
        target=self.p.functions.get(callee,{})
        spec=target.get("task")
        if not spec or len(target["params"])!=1:
            reject("InvalidTaskContract",d,"spawn requires a declared worker")
        mid=module_of(self.qid)
        self.p.access(callee,mid)
        if module_of(callee)!=mid and not target["public"]:
            reject("InaccessibleDefinition",d,"cross-module worker must be public")
        capture=spec["capture"]
        typ,provider=self.source_type(s,source,d)
        op["witness"]=self.witness(typ,capture,provider,s,d)
        form=self.p.signatures[callee][0][0][1]
        if message_buf(typ):
            if not alloc.buffer_type(form) or form[1]!=typ[1]:
                reject("TaskCaptureMismatch",d,"buffer element differs from the worker contract")
            self.buf_access(s,source,"move" if capture=="move" else "share",d)
            if capture=="share":
                self.conflicts(s,s.arrays[source],0,None,"read",dict(d,region=s.buffers[source].region))
        elif typ=="mutex":
            if s.mutexes[source].ended or s.mutexes[source].held:
                reject("MutexMisuse",d,"cannot transfer a held or destroyed protected capability")
        elif typ=="channel":
            ch=s.channels[source]
            if ch.ended or self.message_type(spec["element"],d)!=ch.element:
                reject("TaskCaptureMismatch",d,"channel is destroyed or has a different element type")
        elif typ!=form:
            reject("TaskCaptureMismatch",d,"capture differs from the worker parameter type")
        if nominal(typ) and capture=="value":
            self.consume_sum(s,source,d)
        self.error_edge(op,s,d)
        if capture=="move" or (nominal(typ) and capture=="value"):
            s.transferred[source]={"task":key,"group":group}
            if message_buf(typ):
                s.buffers[source].state="moved"
        result=typ if spec["returns"]=="capture" else self.p.signatures[callee][1]
        g.tasks.append(key)
        s.tasks[key]=Task(group,source,capture,result,provider,spec["kind"]=="async")
        op.update(capture=capture,type="U32" if typ in ("channel","mutex") else external(typ),
                  resultType=external(result),groupIndex=len(g.tasks)-1,provider=provider)
        if self.registry:
            op["function"]=self.registry.function(callee,(),mid,self.chain,self.node)

    def bind_data(self,op,s,typ,provider):
        key=op["id"]
        op["type"]=external(typ)
        if message_buf(typ):
            self.bind_buffer(s,key,typ[1],self.qid+"."+key,provider,"live")
            op["provider"]=provider
        elif nominal(typ):
            s.sums[key]=typ
        else:
            s.values[key]=(typ,None)

    def take_result(self,op,s,d,taskkey):
        t=self.task(s,taskkey,d,True)
        if t.taken:
            reject("ResultAlreadyTaken",dict(d,task=taskkey,group=t.group),"the owning result was already claimed")
        self.error_edge(op,s,d)
        t.taken=message_buf(t.result)
        self.bind_data(op,s,t.result,t.provider)

    def check_wait(self,s,d):
        for key,m in s.mutexes.items():
            if m.held:
                reject("MutexMisuse",dict(d,resource=key),"cannot wait while holding a mutex")

    def group_operation(self,op,s,d):
        key,tag,src=op["id"],op["op"],op.get("source")
        if tag=="group.new":
            self.bound(s,op["limit"],d)
            self.error_edge(op,s,d)
            s.groups[key]=Group()
            return
        g=self.group(s,src,d)
        if tag=="group.joinAll":
            self.check_wait(s,d)
            g.joined=True
        elif tag=="group.end":
            if not g.joined:
                reject("UnjoinedTaskGroup",dict(d,group=src),"group end requires Join All")
            g.ended=True
        else:
            i=op["index"]
            if not g.joined or i>=len(g.tasks):
                reject("InvalidGroupIndex",dict(d,group=src,index=i),"expected a registered slot in a joined group")
            self.take_result(op,s,d,g.tasks[i])

    def task_operation(self,op,s,d):
        key,tag,src=op["id"],op["op"],op.get("source")
        if tag=="task.spawn":
            self.spawn(op,s,d)
        elif tag=="task.fail":
            if not self.contract or op["code"] not in self.contract["errors"]:
                reject("UndeclaredTaskError",dict(d,task=self.qid),"error absent from the task contract")
            self.check_wait(s,d)
            # Terminal transitions delegate owned allocations to the frame ledger.
            s.unwinding=True
        elif tag=="task.value":
            self.take_result(op,s,d,src)
        elif tag in ("task.is","task.status","task.error"):
            op["terminal"]=src not in s.failed
            if op["terminal"] or tag=="task.error":
                self.task(s,src,d,True)
            s.values[key]=("U8" if tag=="task.is" else "U32",None)
        else:
            t=self.task(s,src,d)
            if tag=="task.await":
                self.feature("async",d)
                self.check_wait(s,d)
                t.waited=True
            elif tag=="task.signal" and not t.asynchronous:
                reject("NotAsyncTask",dict(d,task=src,group=t.group),"signal targets an async event")

    def mutex_operation(self,op,s,d):
        key,tag,src=op["id"],op["op"],op.get("source")
        if tag=="mutex.new":
            self.bound(s,op["value"],d)
            self.error_edge(op,s,d)
            s.mutexes[key]=Mutex()
            return
        m=s.mutexes.get(src)
        d=dict(d,resource=src,task=self.qid if self.contract else "parent")
        if not m or m.ended:
            reject("MutexMisuse",d,"operation requires a live protected capability")
        if tag=="mutex.lock":
            if any(other.held for other in s.mutexes.values()):
                reject("MutexMisuse",d,"nested or recursive locks lack an ordering contract")
            m.held=True
        elif tag=="mutex.end":
            if m.formal or m.held or self.captures(s,src):
                reject("MutexMisuse",d,"only the owner can destroy an unlocked, unused mutex")
            m.ended=True
        else:
            if not m.held:
                reject("MutexMisuse",d,"exclusive guard is required")
            if tag=="mutex.unlock":
                m.held=False
            elif tag=="mutex.read":
                s.values[key]=("U32",None)
            else:
                self.bound(s,op["value"],d)
        op["effect"]="synchronize"

    def channel_operation(self,op,s,d):
        key,tag,src=op["id"],op["op"],op.get("source")
        if tag=="channel.new":
            typ=self.message_type(op["element"],d)
            self.bound(s,op["capacity"],d)
            p=op.get("provider")
            if message_buf(typ):
                if not p:
                    reject("UnknownProvider",d,"Buf channel requires its source allocation provider")
                self.provider(s,p,d)
            elif p:
                reject("WrongProvider",d,"a provider is only valid for a Buf channel")
            op["witness"]=self.witness(typ,"move" if message_buf(typ) else "value",p,s,d)
            self.error_edge(op,s,d)
            op["type"]=external(typ)
            s.channels[key]=Channel(typ,p)
            return
        ch=s.channels.get(src)
        d=dict(d,channel=src)
        if not ch or ch.ended:
            reject("InvalidChannel",d,"operation requires a live typed channel")
        if tag=="channel.send":
            value=op["value"]
            typ,prov=self.source_type(s,value,d)
            if ch.element!=typ or prov!=ch.provider:
                reject("ChannelTypeMismatch",dict(d,resource=value,provider=prov),
                       "channel element and allocation provenance must match")
            if message_buf(typ):
                self.buf_access(s,value,"move",d)
            if nominal(typ):
                self.consume_sum(s,value,d)
            self.error_edge(op,s,d)
            op["type"]=external(typ)
            if message_buf(typ) or nominal(typ):
                s.transferred[value]={"channel":src}
                if message_buf(typ):
                    s.buffers[value].state="moved"
        elif tag=="channel.receive":
            self.error_edge(op,s,d)
            self.bind_data(op,s,ch.element,ch.provider)
        elif tag=="channel.close":
            if ch.formal or ch.closed:
                reject("ChannelRights",d,"close requires an open channel owned by this scope")
            ch.closed=True
        elif tag=="channel.end":
            if ch.formal or self.captures(s,src):
                reject("ChannelRights",d,"destroy requires the owner after all users have joined")
            ch.ended=True

    def sum_operation(self,op,s,d):
        typ=self.term(op["type"])
        if not self.sum_supported(typ):
            reject("SendConstraintViolation",d,"transport requires a concrete closed sum with scalar payloads")
        ref=show(typ)
        base=self.sum_layout(typ,d)
        entry=self.sum_probe_entry()
        src=op["value"]
        k=op["id"]
        if op["op"]=="construct":
            params=[] if src is None else [{"id":"p","type":self.scalar(s,src,d)[0]}]
            source=None if src is None else "p"
            result=ref
        else:
            self.usable(s,src,d)
            if s.sums.get(src)!=typ:
                reject("TaskCaptureMismatch",dict(d,resource=src),"match requires the exact nominal sum instance")
            self.consume_sum(s,src,d)
            params=[{"id":"p","type":ref}]
            source="p"
            result=self.term(op["result"])
            if result not in SCALARS:
                reject("ResultTypeMismatch",d,"task sum match must yield a scalar")
        admitted=wire.analyze(self.p.image,[base],[entry,{"id":"Check.check","params":params,
              "result":result,"ops":[{**op,"id":"r","value":source}],"ret":"r"}],entry["id"])
        if admitted["status"]!="Accepted":
            reject(admitted["code"],d,"closed-sums/1 rejected the operation")
        checked=admitted["functions"][1]["ops"][0]
        if op["op"]=="construct":
            op.update(tag=checked["tag"],payloadType=checked["payloadType"])
            s.sums[k]=typ
        else:
            op["arms"]=checked["arms"]
            s.values[k]=(result,None)
            s.transferred[src]={"match":k}

    def consume_sum(self,s,source,d):
        for key,t in self.captures(s,source):
            if t.capture=="share":
                reject("CaptureConflict",dict(d,task=key,group=t.group,resource=source),
                       "a shared sum cannot be consumed while its group retains the read right")

    def check_block(self,body,s,path):
        for i,op in enumerate(body["ops"]):
            d={"definition":self.qid,"task":self.qid,"path":path,"operation":op["id"]}
            if op["op"]=="task.fail" and (i+1!=len(body["ops"]) or not isinstance(body["ret"],str)):
                reject("UnreachableOperation",d,"failure terminates the worker continuation")
            if op["op"]=="async.await":
                if path!=["entry"] or not self.contract or self.contract["kind"]!="async":
                    reject("InvalidSuspension",d,"event await requires a linear async worker continuation")
                self.suspensions[op["id"]]=(len(self.suspensions)+1,
                                             self.used_after(body["ops"][i+1:],body["ret"]))
        return super().check_block(body,s,path)

    @staticmethod
    def used_after(ops,ret):
        """Track SSA operands, including those used only on a later error/return edge."""
        used=set()
        pending=[{"ops":ops,"ret":ret}]
        while pending:
            body=pending.pop()
            term=body["ret"]
            if isinstance(term,str):
                used.add(term)
            else:
                used.add(term["if"])
                pending.extend([term["then"],term["else"]])
            for op in body["ops"]:
                for name in ("source","group","arg","value","provider","left","right","start","end","mid",
                             "index","limit","capacity","alignment","bytes","slots","token"):
                    if isinstance(op.get(name),str):
                        used.add(op[name])
                for name in ("onError","onBounds"):
                    if isinstance(op.get(name),dict):
                        pending.append(op[name])
        return used

    def suspend(self,op,s,d):
        self.check_wait(s,d)
        for key,v in s.loans.items():
            if v.state!="ended":
                reject("BorrowAcrossAwait",dict(d,resource=key,region=v.region),
                       "an ordinary Slice cannot inhabit a managed async frame")
        for key in s.arrays.keys()-s.buffers.keys():
            reject("BorrowAcrossAwait",dict(d,resource=key),"a stack array descriptor cannot survive suspension")
        pc,used=self.suspensions[op["id"]]
        used={s.aliases.get(k,k) for k in used}
        for k,b in s.buffers.items():
            if b.state=="live":
                used.add(k)
                used.add(b.provider)
        used.update(k for k,p in s.providers.items() if not p.closed)
        # Frame re-entry reconstructs the one admitted capture directly from the Runtime.
        used.discard(self.signature[0][0])
        slots=[]
        for k in sorted(used & s.names):
            if k in s.values:
                typ=external(s.values[k][0])
            elif k in s.buffers and k not in s.transferred:
                typ={"buf":external(s.buffers[k].element)}
            elif k in s.providers and not s.providers[k].closed:
                typ="U32"
            else:
                reject("UnsupportedAsyncSpill",dict(d,resource=k),"no managed frame encoding for this live value")
            slots.append({"id":k,"type":typ})
        if len(slots)>32:
            reject("ResourceLimit",dict(d,budgetKind="asyncFrameWords",limit=32),"too many live frame slots")
        op.update(pc=pc,spill=slots,effect="suspend")

    def operation(self,op,s,d):
        tag=op["op"]
        if tag in ("construct","match"):
            self.sum_operation(op,s,d)
            return True
        if tag not in FORMS:
            return super().operation(op,s,d)
        self.feature("tasks",d)
        if self.contract and parent_operation(tag):
            reject("TaskScope",dict(d,task=self.qid),"operation requires the parent orchestration scope")
        if tag.startswith("group."):
            self.group_operation(op,s,d)
        elif tag.startswith("task."):
            self.task_operation(op,s,d)
        elif tag.startswith("mutex."):
            self.mutex_operation(op,s,d)
        elif tag.startswith("channel."):
            self.feature("channels",d)
            self.channel_operation(op,s,d)
        else:
            self.feature("async",d)
            self.suspend(op,s,d)
        for field in ("limit","capacity"):
            if isinstance(op.get(field),str):
                op[field]=s.aliases.get(op[field],op[field])
        return True


def analyze(model,image,budget):
    plan=slices.analyze(model,image,budget,TaskProgram)
    layouts={t["id"]:t for t in plan["types"]}
    for fn in plan["functions"]:
        for t in fn.pop("transportTypes",[]):
            layouts.setdefault(t["id"],t)
    plan["types"]=[layouts[qid] for qid in sorted(layouts)]
    plan["format"]="AURA.Core1.TaskSIR/1"
    return plan
