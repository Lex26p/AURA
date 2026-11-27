"""Build the ordinary Core0 type, dominance and CFG procedures for SIR/1."""
from .type_helpers import *
from . import type_decl, type_flow, type_ops


def topology():
    # RC1 uses the insertion order of declarations and their dependencies to
    # break ties in its ready queue. The order also fixes stack alignment.
    f=Fn("tInsert",("list","n"))
    with when(f,f.eq(cell(f,TEMP_STATE,"n"),0)):
        save(f,TEMP_STATE,"n",1); push(f,"list","n")
    yield out(f)

    f=Fn("tDependencies",("seen","n"))
    f.call("tInsert","seen","n"); f.set("deps",f.call("jObj"))
    with each(f,cell(f,ARG_VALUES,"n"),"v"):
        with when(f,f.ne(get(f,"v","node"),0)):
            f.set("producer",cell(f,VALUE_DEF,"v"))
            with when(f,f.eq(f.call("jGet","deps",ident(f,"producer")),0)):
                f.call("tInsert","seen","producer")
                f.call("jPut","deps",ident(f,"producer"),1); push(f,cell(f,NODE_NAMES,"producer"),"n")
    save(f,PARAM_NAMES,"n",size(f,"deps"))
    yield out(f)

    f=Fn("tReadyQueue",("seen",))
    vararr(f,"order")
    with each(f,"seen","n"):
        with when(f,f.eq(cell(f,PARAM_NAMES,"n"),0)): push(f,"order","n")
    with each(f,"order","ready"):
        with each(f,cell(f,NODE_NAMES,"ready"),"consumer"):
            f.set("left",f.sub(cell(f,PARAM_NAMES,"consumer"),1))
            save(f,PARAM_NAMES,"consumer","left")
            with when(f,f.eq("left",0)): push(f,"order","consumer")
    yield out(f,"order")

    f=Fn("tTopo",("d",))
    f.set("nodes",cell(f,NODES,"d")); vararr(f,"seen")
    with each(f,"nodes","n"):
        save(f,TEMP_STATE,"n",0); save(f,NODE_NAMES,"n",f.call("jArr"))
        save(f,PARAM_NAMES,"n",0)
    with each(f,"nodes","n"): f.call("tDependencies","seen","n")
    f.set("order",f.call("tReadyQueue","seen"))
    with when(f,f.ne(size(f,"order"),size(f,"nodes"))):
        with each(f,"nodes","n"):
            reject(f,f.ne(cell(f,PARAM_NAMES,"n"),0),"InvalidControlFlow","n")
    save(f,TEMP_STATE,"d","order"); yield out(f)

    f=Fn("tExternal",("d",))
    f.set("ext",f.call("jObj")); save(f,BLOCK_FUNC,"d","ext")
    with each(f,get(f,cell(f,abi.SIG,"d"),"parameters"),"p"):
        f.set("t",get(f,"p","type")); f.label("testRef")
        f.branch(f.ne(get(f,"t","ref"),0),"region","doneRef")
        f.label("region"); f.call("jPut","ext",get(f,"t","region"),1)
        f.set("t",get(f,"t","to")); f.jump("testRef")
        f.label("doneRef")
    yield out(f)


def families():
    ops,_=catalog()
    return [
        ("numeric",[r["opID"] for r in ops if r["opID"].startswith(("u8.","u32."))],"tNumeric"),
        ("places",["stack.place","static.place","copy","move","borrow.read","borrow.write","borrow.end","ref.load","ref.store"],"tPlaceOp"),
        ("aggregate",["record.make","record.field","enum.make","array.make"],"tAggregate"),
        ("arrayedge",["array.read","array.write"],"tArrayEdge"),
        ("match",["matchResult","enum.match"],"tMatch"),
        ("propagate",["result.propagate"],"tPropagate"),
        ("control",["br","condbr","return","return.unit"],"tControl"),
        ("resultport",["result.ok","result.err","port.emit034","port.write"],"tResultPort"),
        ("call",["call"],"tCall"),
    ]


def driver():
    f=Fn("tKind",("op",))
    for i,(_,ops,_) in enumerate(families(),1):
        for op in ops:
            with when(f,f.eq("op",key(op))): f.ret(i)
    yield out(f,0)

    for name,_,target in families():
        f=Fn("type"+name,("n",))
        f.set("op",get(f,"n","op")); f.set("args",get(f,"n","args"))
        f.set("fact",f.call("tFact","n")); stop(f)
        inputs={"tNumeric":("n",), "tPropagate":("n","args","fact"), "tCall":("n","args","fact"),
                "tResultPort":("n","op","args","fact"),"tControl":("n","op","args","fact")}
        f.set("result",f.call(target,*inputs.get(target,("n","op","args")))); stop(f)
        put(f,"fact","type","result")
        yield out(f)

    f=Fn("typeJudgement",("n",))
    f.set("which",f.call("tKind",get(f,"n","op")))
    for i,(name,_,_) in enumerate(families(),1):
        with when(f,f.eq("which",i)): f.ret(f.call("type"+name,"n"))
    reject(f,f.eq("n","n"),"UnknownRequiredOp","n"); yield out(f)

    f=Fn("typeCheck",("d",))
    with each(f,cell(f,TEMP_STATE,"d"),"n"):
        f.call("typeJudgement","n"); stop(f)
    yield out(f)

    for name,target in (("typeIndices","tIndex"),("typeGraph","tGraph"),("typeControlFlow","tFlow"),("typeOrder","tTopo"),
                        ("typeExternal","tExternal"),("typeFunctions","typeCheck")):
        f=Fn(name)
        if name=="typeIndices":
            f.set("programPoints",0)
        with each(f,f.rd(abi.FNS),"d"):
            if name=="typeIndices":
                # W2 admits the whole function before processing its block arguments.
                f.set("programPoints",f.add("programPoints",1))
                with each(f,get(f,body(f,"d"),"blocks"),"b"):
                    f.set("programPoints",f.add("programPoints",f.add(2,size(f,get(f,"b","operations")))))
                with when(f,f.gt("programPoints",f.rd(abi.BUDGET))):
                    f.wr(abi.FAULT_RULE,key("number of declarations and program points"))
                    f.wr(abi.FAULT_EXPECTED,f.call("jUint",f.rd(abi.BUDGET)))
                    f.wr(abi.FAULT_ACTUAL,f.call("jUint","programPoints"))
                    f.wr(abi.BLAME,"d"); f.wr(abi.FAULT,abi.ERROR["ResourceLimit"]); f.ret(0)
            f.call(target,"d"); stop(f)
        yield out(f)

    f=Fn("typeStatics")
    with each(f,declarations(f),"d"):
        with when(f,f.eq(get(f,"d","kind"),key("static"))): f.call("tStatic","d"); stop(f)
    yield out(f)


STAGES=("tLayouts","tDeclarations","typeStatics","typeIndices","typeGraph","typeControlFlow",
        "typeOrder","typeExternal","typeFunctions")


def definitions():
    return [*type_decl.primitives(),*type_decl.normalize(),*type_decl.declarations_source(),
            *type_decl.constants(),*type_flow.collections(),*type_flow.cfg(),*type_ops.values(),
            *type_ops.data_ops(),*type_ops.control_ops(),*type_ops.calls(),*topology(),*driver()]
