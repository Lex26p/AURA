"""Lower a checked slices/1 plan to Core0 stack places, typed refs and checked CFG edges."""
from dataclasses import dataclass

from carrier import Function, binding, c, literal


@dataclass(frozen=True)
class View:
    place: dict
    element: str
    region: str
    start: dict
    end: dict


def word(n):
    return {"u32": n}


def stack_region(fn):
    formals = [p["type"]["region"] for p in fn["params"] if isinstance(p["type"],dict)]
    return "sliceLocal" if "sliceLocal" not in formals else "sliceLocal2"


def operations(body):
    """Visit nested terminal continuations as well as the ordinary instruction list."""
    for op in body["ops"]:
        yield op
        if isinstance(op.get("onBounds"), dict):
            yield from operations(op["onBounds"])
    ret = body["ret"]
    if isinstance(ret, dict) and "if" in ret:
        for branch in ("then","else"):
            yield from operations(ret[branch])


class SliceFunction(Function):
    def __init__(self, fn, declarations, capacities):
        super().__init__(fn)
        self.declarations = declarations
        self.capacities = capacities
        self.views = {}
        self.widths = {}
        self.physical_params = []
        # Core0 calls bind every formal region, including private stack binders.
        # Actual stack places carry distinct @place identities at each call.
        self.local_region = stack_region(fn)
        self.regions = [self.local_region]
        self.effects = []
        for param in fn["params"]:
            key, typ = param["id"], param["type"]
            if isinstance(typ, dict):
                elem, region = typ["slice"], typ["region"]
                mode = "write" if typ["mode"] == "mut" else "read"
                self.regions.append(region)
                self.effects.append(c.eff("Read",region))
                if mode == "write":
                    self.effects.append(c.eff("Write",region))
                # These names belong to the private lowered ABI. The source formal
                # and its region identity are retained in the checked SIR.
                self.physical_params.extend([c.param("base",c.ref(mode,region,self.backing(elem))),
                                             c.param("start","U32"),c.param("end","U32")])
                self.views[key] = View(c.p("base"),elem,region,c.p("start"),c.p("end"))
                del self.values[key]
            else:
                self.physical_params.append(c.param(key,typ))
                self.widths[key] = typ

    def backing(self, element):
        return {"array":self.capacities[element],"element":element}

    def u32(self, operand):
        return word(operand) if isinstance(operand,int) else self.values[operand]

    def math(self, kind, left, right, failed):
        if "u32" in left and "u32" in right:
            value = left["u32"] + right["u32"] if kind=="add" else left["u32"] - right["u32"]
            if 0 <= value <= 0xffffffff:
                return word(value)
        if right == word(0):
            return left
        if kind=="add" and left == word(0):
            return right
        if kind=="sub" and left == right:
            return word(0)
        value = self.node("u32."+kind+".checked",left,right)
        ok = self.key()
        self.finish(c.n(self.key(),"matchResult",value,[
            {"tag":"Ok","edge":c.edge(ok)},
            {"tag":"Overflow" if kind=="add" else "Underflow","edge":c.edge(failed)}]))
        return self.join(ok,"U32")

    def length(self, v):
        return self.math("sub",v.end,v.start,self.error())

    def absolute(self, v, index):
        return self.math("add",v.start,index,self.error())

    def check(self, left, comparison, right, failed):
        if "u32" in left and "u32" in right:
            a,b = left["u32"],right["u32"]
            if (a<=b if comparison=="le" else a<b):
                return
        passed=self.key()
        condition=self.node("u32."+comparison,left,right)
        self.finish(c.n(self.key(),"condbr",condition,c.edge(passed),c.edge(failed)))
        self.begin(passed)

    def bit(self, condition):
        yes,no,join = self.key(),self.key(),self.key()
        self.finish(c.n(self.key(),"condbr",condition,c.edge(yes),c.edge(no)))
        for label,value in ((yes,1),(no,0)):
            self.begin(label)
            self.finish(c.br(self.key(),join,literal("U8",value)))
        return self.join(join,"U8")

    def save_scope(self):
        return self.values.copy(),self.widths.copy(),self.views.copy()

    def restore_scope(self, scope):
        self.values,self.widths,self.views=scope

    def failure_target(self, op):
        """Emit the verified error exit separately, with the incoming loan state."""
        if "onBounds" not in op:
            return self.error()
        failed=self.key()
        continuation = (self.block,self.params,self.ops)
        env=self.save_scope()
        self.begin(failed)
        target=op["onBounds"]
        if isinstance(target,dict):
            self.body(target)
        else:
            self.finish(c.ret(literal(self.f["result"],target),self.key()))
        self.block,self.params,self.ops=continuation
        self.restore_scope(env)
        return failed

    def array(self, op):
        typ=op["element"]
        init=op["values"]
        backing=self.backing(typ)
        slot=self.node("stack.place",backing)
        values=[literal(typ,x) for x in init]
        values.extend(literal(typ,0) for _ in range(backing["array"]-len(values)))
        seed=self.node("array.make",backing,values)
        self.node("ref.store",slot,seed)
        self.views[op["id"]]=View(slot,typ,self.local_region,word(0),word(len(init)))

    def borrow(self, op):
        src=self.views[op["source"]]
        failure=self.failure_target(op)
        start,end=self.u32(op["start"]),self.u32(op["end"])
        self.check(start,"le",end,failure)
        self.check(end,"le",self.length(src),failure)
        self.views[op["id"]]=View(src.place,src.element,src.region,
                                  self.absolute(src,start),self.absolute(src,end))

    def split(self, op):
        src=self.views[op["source"]]
        mid=self.u32(op["mid"])
        self.check(mid,"le",self.length(src),self.failure_target(op))
        pivot=self.absolute(src,mid)
        self.views[op["left"]]=View(src.place,src.element,src.region,src.start,pivot)
        self.views[op["right"]]=View(src.place,src.element,src.region,pivot,src.end)

    def access(self, op):
        src=self.views[op["source"]]
        idx=self.u32(op["index"])
        read=op["op"].endswith(".read")
        typ=src.element if read else "U8"
        hit,join=self.key(),self.key()
        failed=self.key() if "onBounds" in op else self.error()
        self.check(idx,"lt",self.length(src),failed)
        absolute=self.absolute(src,idx)
        args=[src.place,absolute]
        if not read:
            args.append(self.values[op["value"]])
        self.finish(c.n(self.key(),"array.read" if read else "array.write",*args,c.edge(hit),c.edge(failed)))
        if read:
            value=self.join(hit,typ)
        else:
            self.begin(hit)
            value=literal("U8",1)
        self.finish(c.br(self.key(),join,value))
        if "onBounds" in op:
            self.begin(failed)
            self.finish(c.br(self.key(),join,literal(typ,op["onBounds"])))
        return self.join(join,typ),typ

    def call(self, op):
        callee=self.declarations[op["function"]]
        caller_module=self.f["id"].split(".")[0]
        module,name=callee["id"].split(".")
        imported=module!=caller_module
        memory = callee.get("dialect") != "value"
        regions = [(stack_region(callee),self.local_region)] if memory else []
        args = []
        loan=None
        if callee["params"]:
            typ=callee["params"][0]["type"]
            if isinstance(typ,dict):
                src=self.views[op["arg"]]
                mode="borrow.write" if typ["mode"]=="mut" else "borrow.read"
                loan=self.node(mode,src.place)
                args=[loan,src.start,src.end]
                regions.append((typ["region"],src.region))
            else:
                args=[self.values[op["arg"]]]
        node=self.key()
        self.ops.append(c.call(node,binding(callee["id"]) if imported else name,*args,
                               regions=regions,imported=imported))
        if loan is not None:
            self.node("borrow.end",loan)
        return c.v(node),callee["result"]

    def emit_operation(self, op):
        tag=op["op"]
        if tag=="array.new":
            self.array(op)
            return
        if tag in ("slice.borrow","slice.sub"):
            self.borrow(op)
            return
        if tag=="slice.split":
            self.split(op)
            return
        if tag=="loan.end":
            del self.views[op["source"]]
            return
        if tag in ("slice.read","slice.write","array.read","array.write"):
            value,typ=self.access(op)
        elif tag=="slice.len":
            value,typ=self.length(self.views[op["source"]]),"U32"
        elif tag=="slice.empty":
            src=self.views[op["source"]]
            value,typ=self.bit(self.node("u32.eq",src.start,src.end)),"U8"
        elif tag=="const":
            typ=op["type"]
            value=literal(typ,op["value"])
        elif tag=="add":
            value,typ=self.checked_add(op),op["type"]
        elif tag=="eq":
            width=self.widths[op["left"]]
            test=self.node(width.lower()+".eq",self.values[op["left"]],self.values[op["right"]])
            value,typ=self.bit(test),"U8"
        elif tag=="bound.add":
            failed=self.failure_target(op)
            value,typ=self.math("add",self.u32(op["left"]),self.u32(op["right"]),failed),"U32"
        elif tag=="call":
            value,typ=self.call(op)
        else:
            raise ValueError("unrecognized checked slice instruction "+tag)
        self.values[op["id"]]=value
        self.widths[op["id"]]=typ

    def body(self, body):
        for op in body["ops"]:
            self.emit_operation(op)
        ret=body["ret"]
        if isinstance(ret,str):
            self.finish(c.ret(self.values[ret],self.key()))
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
            self.finish(c.br(self.key(),self.fault))
        fn=c.fn(self.f["id"].split(".")[1],self.physical_params,self.f["result"],self.blocks,
                regions=self.regions,effects=self.effects)
        # Error exits may have been materialized before entry was closed.
        fn["body"]["entry"]="entry"
        return fn


def encode(model, plan):
    """Physical slice parameters are (typed backing reference, U32 start, U32 end)."""
    project=model["project"]["id"]
    declarations={f["id"]:f for f in plan["functions"]}
    capacities={"U8":1,"U32":1}
    for fn in declarations.values():
        for op in operations(fn):
            if op["op"]=="array.new":
                t=op["element"]
                capacities[t]=max(capacities[t],len(op["values"]))
    modules,imports={},{}
    for fid,fn in sorted(declarations.items()):
        module,local=fid.split(".")
        target=modules.setdefault(module,c.mod(module,[]))
        if fn.get("dialect") == "value":
            # Ordinary scalar/closed-sum helpers retain the R2 physical ABI
            # and its native pack/switch plan, even in a slices/1 project.
            definition=Function(fn).emit()
        else:
            definition=SliceFunction(fn,declarations,capacities).emit()
        if fn["public"]:
            target["exports"].append({"id":"s."+local,"view":"api","target":local})
        else:
            definition["visibility"]="private"
        target["definitions"].append(definition)
        for op in operations(fn):
            if op["op"]=="call":
                callee=op.get("resolvedCallee",op["function"])
                if callee.split(".")[0]!=module:
                    imports.setdefault(module,set()).add(callee)
    for module,targets in sorted(imports.items()):
        for fid in sorted(targets):
            provider,name=fid.split(".")
            link=c.link(project,modules[provider],name)
            link["id"]=binding(fid)
            modules[module]["imports"].append(link)
    module,name=plan["entry"].split(".")
    return c.cj1.encode(c.package(project,list(modules.values()),entry=name,owner=module))
