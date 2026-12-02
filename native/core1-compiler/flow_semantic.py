"""Check and specialize ordinary data-flow functions into typed, block-argument SSA."""
from collections import deque
from flow_frontend import inspect
import flow_ownership as ownership
from flow_types import INTEGER_BITS, WIDE, Types, fail, spelling
from flow_wire import FlowPolicy
from generic_semantic import digest

HOST_SOURCES=("flow_frontend.py","flow_types.py","flow_semantic.py","flow_wire.py","flow_ownership.py","generic_semantic.py")


class Program(Types):
    def __init__(self,model,owners,policy,budget):
        super().__init__(model,owners)
        self.entry=model["project"]["entry"]
        self.policy=policy
        self.products={}
        self.active_calls=[]
        self.budget=budget or {}
        self.instances=set()
        self.checking=False

    def signature(self,qid,args):
        decl=self.functions[qid]
        mid=qid.split(".")[0]
        env=self.bind(qid,decl,args)
        params=self.parameters(decl["params"],env,mid)
        result=self.resolve(decl["result"],env,mid)
        if self.layouts[result]["kind"]=="range":
            fail("BorrowEscape",qid)
        for p in params:
            if p["type"]=="Unit":
                fail("InvalidParameterType",qid+"."+p["id"])
        return env,params,result

    def parameters(self,rows,env,mid):
        return [{"id":p["id"],"type":self.resolve(p["type"],env,mid)} for p in rows]

    def witness_signatures(self,decl,env,mid):
        return {p["id"]:([self.resolve(t,env,mid) for t in p["params"]],self.resolve(p["result"],env,mid))
                for p in decl.get("witnessParams",[])}

    def instance(self,qid,args,bindings):
        f=self.functions[qid]
        ident=spelling(qid,f.get("version",1),args)
        if bindings:
            ident+="#"+",".join(k+"="+v for k,v in sorted(bindings.items()))
        if ident in self.active_calls or len(self.active_calls)>=48:
            fail("RecursiveFlowCall",qid)
        if ident in self.products and not self.checking:
            return ident
        env,params,result=self.signature(qid,args)
        mid=qid.split(".")[0]
        wtypes=self.witness_signatures(f,env,mid)
        if set(wtypes)!=set(bindings): fail("WitnessArgumentCount",qid)
        if not self.checking and (args or bindings):
            self.instances.add(ident)
            if len(self.instances)>self.budget.get("maxInstances",64):
                fail("InstantiationLimit",qid)
        self.active_calls.append(ident)
        scope=Body(self,qid,env,params,result,wtypes,bindings)
        blocks=scope.compile()
        self.active_calls.pop()
        if not self.checking:
            self.products[ident]={"id":ident,**self.definitions["function:"+qid],
                                  "params":params,"result":result,"effects":sorted(f["effects"]),
                                  "typeArgs":args,"witnesses":bindings,"blocks":blocks}
        return ident

    def check_all(self):
        self.checking=True
        for qid,decl in self.decls.items():
            self.nominal(qid,self.symbolic(qid,decl))
        for qid,f in self.functions.items():
            self.instance(qid,self.symbolic(qid,f),{p["id"]:"$"+p["id"] for p in f.get("witnessParams",[])})
        self.checking=False


class Body:
    def __init__(self,p,qid,env,params,result,wtypes,bindings):
        self.p=p
        self.qid=qid
        self.mid=qid.split(".")[0]
        self.env=env
        self.decl=p.functions[qid]
        self.params=params
        self.result=result
        self.wtypes=wtypes
        self.bindings=bindings
        self.blocks={b["id"]:b for b in self.decl["blocks"]}
        if "entry" not in self.blocks or self.blocks["entry"]["params"]:
            fail("InvalidFlowEntry",qid)
        self.block_params={k:p.parameters(b["params"],env,self.mid) for k,b in self.blocks.items()}
        self.graph={k:set() for k in self.blocks}

    def error(self,code,**detail):
        fail(code,{"function":self.qid,"block":self.block,"operation":self.location,**detail})

    def typed(self,raw):
        return self.p.resolve(raw,self.env,self.mid)

    def use(self,ident,consume=False):
        if ident not in self.names:
            self.error("UnknownLocal",resource=ident)
        t=self.names[ident]
        if not self.p.layouts[t]["copy"]:
            if ident not in self.live:
                self.error("UseAfterMove",resource=ident)
            if consume:
                if ident in self.loans.values(): self.error("BorrowConflict",resource=ident)
                self.live.remove(ident)
        return t

    def expect(self,actual,expected,code="FlowTypeMismatch"):
        if actual!=expected:
            self.error(code,expected=expected,actual=actual)

    def add_name(self,ident,t):
        if ident in self.names: self.error("DuplicateLocal",resource=ident)
        self.names[ident]=t
        if not self.p.layouts[t]["copy"]: self.live.add(ident)

    def effect(self,effects):
        if not set(effects)<=set(self.decl["effects"]):
            self.error("UndeclaredEffect",required=sorted(effects))

    def call(self,op):
        called=op.get("function")
        if called is None:
            witness=op["witness"]
            if witness not in self.wtypes: self.error("UnknownWitness",witness=witness)
            types,result=self.wtypes[witness]
            target=self.bindings[witness]
            concrete=target if self.p.checking else self.p.instance(target,[],{})
        else:
            f=self.p.access(called,self.mid,self.p.functions)
            self.effect(f["effects"])
            args=[self.typed(t) for t in op.get("typeArgs",[])]
            env,ps,result=self.p.signature(called,args)
            types=[p["type"] for p in ps]
            expected=self.p.witness_signatures(f,env,called.split(".")[0])
            supplied=op.get("witnesses",{})
            if set(supplied)!=set(expected):
                self.error("WitnessArgumentCount",function=called)
            bindings={}
            for wid,ref in sorted(supplied.items()):
                if "." in ref:
                    actual=self.p.access(ref,self.mid,self.p.functions)
                    if actual["effects"] or actual.get("typeParams") or actual.get("witnessParams"):
                        self.error("WitnessSignatureMismatch",witness=ref)
                    _,inputs,output=self.p.signature(ref,[])
                    signature=([p["type"] for p in inputs],output)
                    bindings[wid]=ref
                elif ref in self.wtypes:
                    signature=self.wtypes[ref]
                    bindings[wid]=self.bindings[ref]
                else:
                    self.error("UnknownWitness",witness=ref)
                self.expect(signature,expected[wid],"WitnessSignatureMismatch")
            concrete=called if self.p.checking else self.p.instance(called,args,bindings)
        if len(types)!=len(op["args"]):
            self.error("ArgumentCount",expected=len(types),actual=len(op["args"]))
        for arg,t in zip(op["args"],types):
            self.expect(self.use(arg,consume=True),t)
        return result,{"op":"call","function":concrete,"args":op["args"]}

    def operation(self,op):
        kind=op["op"]
        row=dict(op)
        if kind in ownership.OPERATIONS:
            t=ownership.operation(self,op)
        elif kind=="const":
            t=self.typed(op["type"])
            if t not in INTEGER_BITS or op["value"] >= 1<<INTEGER_BITS[t]: self.error("InvalidLiteral",type=t)
        elif kind in ("eq","lt","add"):
            t=self.use(op["left"]); self.expect(self.use(op["right"]),t)
            if t not in INTEGER_BITS: self.error("InvalidScalarOperation",type=t)
            if kind=="add" and op["overflow"] >= 1<<INTEGER_BITS[t]: self.error("InvalidLiteral",type=t)
            if kind!="add": t="U8"
        elif kind=="size.widen":
            self.p.size_profile()
            source=self.use(op["value"]); t=self.typed(op["type"])
            if source not in INTEGER_BITS or t not in INTEGER_BITS or INTEGER_BITS[source]>INTEGER_BITS[t]:
                self.error("InvalidSizeConversion",source=source,target=t)
        elif kind=="copy":
            t=self.use(op["value"])
            if not self.p.layouts[t]["copy"]: self.error("NonCopyValue",resource=op["value"])
        elif kind=="record":
            t=self.typed(op["type"]); layout=self.p.layouts[t]
            if layout["kind"]!="record": self.error("ExpectedRecord",type=t)
            fs=layout["fields"]; values=op["fields"]
            if set(values)!={f["id"] for f in fs}: self.error("RecordFields",type=t)
            row["fields"]=[values[f["id"]] for f in fs]
            for f,value in zip(fs,row["fields"]):
                self.expect(self.use(value,consume=True),f["type"])
        elif kind=="field":
            owner=self.use(op["source"]); layout=self.p.layouts[owner]
            fs=layout.get("fields",[])
            f=next((f for f in fs if f["id"]==op["field"]),None)
            if f is None: self.error("UnknownField",field=op["field"],type=owner)
            t=f["type"]
            if not self.p.layouts[t]["copy"]:
                if any(not self.p.layouts[other["type"]]["copy"] for other in fs if other!=f):
                    self.error("PartialMove",type=owner)
                self.use(op["source"],consume=True)
        elif kind=="construct":
            t=self.typed(op["type"]); layout=self.p.layouts[t]
            variant=next((v for v in layout.get("variants",[]) if v["id"]==op["variant"]),None)
            if variant is None: self.error("UnknownVariant",variant=op["variant"])
            actual="Unit" if op["value"] is None else self.use(op["value"],consume=True)
            self.expect(actual,variant["type"])
        elif kind in ("call","witness.call"):
            t,row=self.call(op)
        elif kind=="range.len":
            layout=self.p.layouts[self.use(op["source"])]
            if layout["kind"]!="range": self.error("ExpectedRange")
            t=layout.get("index","U32")
        elif kind in ("input.size.range","input.size.limit"):
            self.effect(["input"]); self.p.size_profile()
            t=(self.typed({"slice":"U32","index":"USize","mode":"read","region":"input"})
               if kind=="input.size.range" else "USize")
        elif kind.startswith("input."):
            self.effect(["input"])
            t=self.typed({"slice":"U32","mode":"read","region":"input"}) if kind=="input.range" else "U32"
        elif kind=="output.word":
            self.effect(["output"]); self.expect(self.use(op["value"]),"U32"); t="Unit"
        elif kind=="output.wide":
            self.effect(["output"]); self.p.size_profile()
            t=self.use(op["value"])
            if t not in WIDE: self.error("InvalidScalarOperation",type=t)
            t="Unit"
        else:
            self.error("UnknownOperation",kind=kind)
        self.add_name(op["id"],t)
        return {**row,"id":op["id"],"type":t}

    def edge(self,target,provided=()):
        dest=target["block"]
        if dest not in self.blocks or dest=="entry":
            self.error("InvalidBlockTarget",target=dest)
        self.graph[self.block].add(dest)
        old_names=self.names.copy(); old_live=self.live.copy()
        if self.loans: self.error("BorrowEscape",resources=sorted(self.loans))
        for value,t in provided: self.add_name(value,t)
        values=[self.use(v,consume=True) for v in target["args"]]
        expected=[v["type"] for v in self.block_params[dest]]
        compatible=(values==expected and not self.live)
        if not self.p.policy.edge(len(expected),len(values),compatible):
            if self.live: self.error("UntransferredOwner",resources=sorted(self.live),target=dest)
            self.error("BlockArgumentMismatch",target=dest,expected=expected,actual=values)
        self.names,self.live=old_names,old_live

    def terminator(self,t):
        kind=t["op"]
        if kind in ownership.TERMS:
            ownership.terminator(self,t)
        elif kind=="return":
            actual=self.use(t["value"],consume=True) if t["value"] is not None else "Unit"
            self.expect(actual,self.result,"ReturnTypeMismatch")
            if self.live: self.error("UntransferredOwner",resources=sorted(self.live))
        elif kind=="jump":
            self.edge(t["to"])
        elif kind=="branch":
            self.expect(self.use(t["condition"]),"U8")
            self.edge(t["then"]); self.edge(t["else"])
        elif kind=="read":
            span=self.p.layouts[self.use(t["source"])]
            if span["kind"]!="range": self.error("ExpectedRange")
            self.expect(self.use(t["index"]),span.get("index","U32"))
            self.edge(t["ok"],[("$value",span["element"])]); self.edge(t["error"])
        elif kind in ("size.add","size.mul","size.convert"):
            self.p.size_profile()
            if kind=="size.convert":
                source=self.use(t["source"]); result=self.typed(t["type"])
                if source not in INTEGER_BITS or result not in INTEGER_BITS:
                    self.error("InvalidSizeConversion",source=source,target=result)
            else:
                result=self.use(t["left"]); self.expect(self.use(t["right"]),result)
                if result not in WIDE: self.error("InvalidScalarOperation",type=result)
            self.edge(t["ok"],[("$value",result)])
            self.edge(t["error"],[("$error","SizeError")])
        elif kind=="match":
            val=self.use(t["source"],consume=True); shape=self.p.layouts[val]
            if shape["kind"]!="sum": self.error("ExpectedSum")
            variants={v["id"]:v["type"] for v in shape["variants"]}
            if sorted(v["variant"] for v in t["arms"])!=sorted(variants):
                self.error("NonExhaustiveMatch",type=val)
            for arm in t["arms"]:
                payload=variants[arm["variant"]]
                self.edge(arm["to"],[] if payload=="Unit" else [("$payload",payload)])
        return t

    def compile(self):
        result=[]
        for key,b in self.blocks.items():
            self.block=key; self.location=key
            self.names={}; self.live=set(); self.loans={}
            for param in (self.params if key=="entry" else self.block_params[key]):
                self.add_name(param["id"],param["type"])
            ops=[]
            for op in b["ops"]:
                self.location=op["id"]
                ops.append(self.operation(op))
            self.location="term"
            term=self.terminator(b["term"])
            result.append({"id":key,"ops":ops,"params":self.block_params[key],"term":term})
        seen=set(); todo=deque(["entry"])
        while todo:
            block=todo.pop()
            if block not in seen:
                seen.add(block); todo.extend(self.graph[block])
        if len(seen)!=len(self.blocks): self.error("UnreachableBlock",blocks=sorted(self.blocks.keys()-seen))
        return result


def analyze(model,image,budget=None,owners=None):
    inspect(model)
    policy=FlowPolicy(image)
    checked=Program(model,owners,policy,budget)
    checked.check_all()
    # Template variables have opaque layout and never enter the physical plan.
    p=Program(model,owners,policy,budget)
    f=p.functions.get(p.entry)
    if not f or f["params"] or f["result"]!="U8" or not f["public"] or f.get("typeParams") or f.get("witnessParams"):
        fail("InvalidEntry",p.entry)
    entry=p.instance(p.entry,[],{})
    functions=[p.products[q] for q in sorted(p.products)]
    inputs={op["op"] for fn in functions for b in fn["blocks"] for op in b["ops"] if op["op"].startswith("input.")}
    wide=bool(inputs & {"input.size.range","input.size.limit"})
    if wide and inputs & {"input.range","input.limit"}:
        fail("IncompatibleInputFrame","one stdin frame must have one header format")
    return {"format":"AURA.Core1.FlowSIR/1","project":p.project,"entry":entry,
            **({"inputWire":"wide/1"} if wide else {}),
            "types":p.layouts,"functions":functions,"definitions":p.definitions}
