"""Native SSA value binding, reachable CFG, dominance, and dependency order."""
from .type_helpers import *

NODE_EDGES = DECL_READY


def collections():
    f=Fn("tRole",("values","edges","arg","role"))
    with when(f,f.eq("role",1)): push(f,"values","arg"); f.ret(0)
    with when(f,f.eq("role",2)):
        with each(f,"arg","v"): push(f,"values","v")
        f.ret(0)
    with when(f,f.eq("role",3)):
        with each(f,"arg","pair"): push(f,"values",get(f,"pair","value"))
        f.ret(0)
    with when(f,f.eq("role",4)):
        push(f,"edges","arg")
        with each(f,get(f,"arg","args"),"v"): push(f,"values","v")
        f.ret(0)
    with each(f,"arg","case"):
        f.set("edge",get(f,"case","edge")); push(f,"edges","edge")
        with each(f,get(f,"edge","args"),"v"): push(f,"values","v")
    yield out(f)

    f=Fn("tArguments",("n",))
    ops,_=catalog()
    roles={"v":1,"values":2,"fields":3,"edge":4,"cases":5}
    shapes={}
    f.set("args",get(f,"n","args")); f.set("op",get(f,"n","op"))
    vararr(f,"values"); vararr(f,"edges")
    save(f,ARG_VALUES,"n","values"); save(f,NODE_EDGES,"n","edges")
    for op in ops:
        signature=tuple((i,roles[k]) for i,k in enumerate(op["wire"]) if k in roles)
        label=shapes.setdefault(signature,"group"+str(len(shapes)))
        with when(f,f.eq("op",key(op["opID"]))): f.jump(label)
    reject(f,f.eq("n","n"),"UnknownRequiredOp","n"); f.ret(0)
    for shape,label in shapes.items():
        f.label(label)
        for i,r in shape: f.call("tRole","values","edges",at(f,"args",i),r)
        f.ret(0)
    yield f.done()

    f=Fn("tNames",("items",))
    f.set("map",f.call("jObj"))
    with each(f,"items","item"): f.call("jPut","map",ident(f,"item"),"item")
    yield out(f,"map")

    f=Fn("tIndexNode",("d","b","n"))
    save(f,NODE_BLOCK,"n","b"); save(f,NODE_FUNC,"n","d")
    f.call("jPut",cell(f,NODE_NAMES,"d"),ident(f,"n"),"n")
    push(f,cell(f,NODES,"d"),"n")
    f.call("tArguments","n")
    yield out(f)

    f=Fn("tIndex",("d",))
    f.set("blocks",get(f,body(f,"d"),"blocks"))
    save(f,NODES,"d",f.call("jArr")); save(f,NODE_NAMES,"d",f.call("jObj"))
    save(f,BLOCK_NAMES,"d",f.call("tNames","blocks"))
    save(f,PARAM_NAMES,"d",f.call("tNames",get(f,get(f,body(f,"d"),"contract"),"parameters")))
    with each(f,"blocks","b"):
        save(f,BLOCK_FUNC,"b","d")
        save(f,PARAM_NAMES,"b",f.call("tNames",get(f,"b","parameters")))
        f.call("tParameters",get(f,"b","parameters")); stop(f)
        save(f,SUCCS,"b",f.call("jArr")); save(f,PREDS,"b",f.call("jArr"))
        with each(f,get(f,"b","operations"),"n"): f.call("tIndexNode","d","b","n")
        f.call("tIndexNode","d","b",get(f,"b","terminator"))
    yield out(f)

    f=Fn("tBindValue",("d","v"))
    f.set("id",get(f,"v","node"))
    with when(f,f.ne("id",0)):
        f.ret(f.call("jGet",cell(f,NODE_NAMES,"d"),"id"))
    f.set("param",get(f,"v","param"))
    with when(f,f.eq("param",0)): f.ret(0)
    f.set("owner","d"); f.set("id",get(f,"v","block"))
    with when(f,f.ne("id",0)): f.set("owner",f.call("jGet",cell(f,BLOCK_NAMES,"d"),"id"))
    yield out(f,f.call("jGet",cell(f,PARAM_NAMES,"owner"),"param"))

    f=Fn("tConnectNode",("d","n"))
    with each(f,cell(f,ARG_VALUES,"n"),"v"):
        save(f,VALUE_DEF,"v",f.call("tBindValue","d","v"))
    f.set("b",cell(f,NODE_BLOCK,"n")); f.set("names",cell(f,BLOCK_NAMES,"d"))
    with each(f,cell(f,NODE_EDGES,"n"),"edge"):
        f.set("id",get(f,"edge","target")); f.set("dest",f.call("jGet","names","id"))
        reject(f,f.eq("dest",0),"InvalidControlFlow","n")
        save(f,EDGE_DEST,"edge","dest"); f.set("peers",cell(f,SUCCS,"b"))
        with when(f,f.eq(f.call("tCount","peers","id"),0)):
            push(f,"peers","id"); push(f,cell(f,PREDS,"dest"),ident(f,"b"))
    yield out(f)

    f=Fn("tGraph",("d",))
    f.set("blocks",get(f,body(f,"d"),"blocks"))
    with each(f,cell(f,NODES,"d"),"n"):
        f.call("tConnectNode","d","n"); stop(f)
    with each(f,"blocks","b"):
        f.call("jOrder",cell(f,SUCCS,"b")); f.call("jOrder",cell(f,PREDS,"b"))
    yield out(f)


def cfg():
    f=Fn("tDFS",("d","entry"))
    vararr(f,"post")
    f.set("level",1); save(f,DFS_MARK,"entry",1)
    f.wr(STACK,"entry"); f.wr(STACK_IDX,0)
    f.label("scan")
    with when(f,f.eq("level",0)): f.ret("post")
    f.set("i",f.sub("level",1)); f.set("b",cell(f,STACK,"i"))
    f.set("j",cell(f,STACK_IDX,"i")); f.set("peers",cell(f,SUCCS,"b"))
    with when(f,f.ge("j",size(f,"peers"))):
        push(f,"post","b"); f.set("level","i"); f.jump("scan")
    save(f,STACK_IDX,"i",f.add("j",1))
    f.set("to",f.call("jGet",cell(f,BLOCK_NAMES,"d"),at(f,"peers","j")))
    with when(f,f.eq(cell(f,DFS_MARK,"to"),0)):
        reject(f,f.ge("level",900),"ResourceLimit","b")
        save(f,DFS_MARK,"to",1); save(f,STACK,"level","to")
        save(f,STACK_IDX,"level",0); f.set("level",f.add("level",1))
    f.jump("scan"); yield f.done()

    f=Fn("tAncestor",("x","y"))
    f.set("a","x"); f.set("b","y"); f.label("loop")
    with when(f,f.eq("a","b")): f.ret("a")
    f.branch(f.gt(cell(f,POST,"a"),cell(f,POST,"b")),"left","right")
    f.label("left"); f.set("a",cell(f,DOM_PARENT,"a")); f.jump("loop")
    f.label("right"); f.set("b",cell(f,DOM_PARENT,"b")); f.jump("loop"); yield f.done()

    f=Fn("tDoms",("d","entry","order"))
    save(f,DOM_PARENT,"entry","entry")
    f.label("pass"); f.set("changed",0)
    with each(f,"order","b",start=1):
        f.set("parent",0)
        with each(f,cell(f,PREDS,"b"),"id"):
            f.set("p",f.call("jGet",cell(f,BLOCK_NAMES,"d"),"id"))
            with when(f,f.ne(cell(f,DOM_PARENT,"p"),0)):
                f.branch(f.eq("parent",0),"first","merge")
                f.label("first"); f.set("parent","p"); f.jump("nextParent")
                f.label("merge"); f.set("parent",f.call("tAncestor","parent","p")); f.jump("nextParent")
                f.label("nextParent")
        with when(f,f.ne("parent",cell(f,DOM_PARENT,"b"))):
            save(f,DOM_PARENT,"b","parent"); f.set("changed",1)
    with when(f,f.ne("changed",0)): f.jump("pass")
    yield out(f)

    f=Fn("tDominanceFailure",("d","b","n","v"))
    f.wr(abi.FAULT_RULE,key("definition must dominate its use, including edge arguments"))
    f.wr(abi.FAULT_EXPECTED,"v"); f.wr(abi.FAULT_ACTUAL,ident(f,"n"))
    f.wr(abi.EFFECT_FUNCTION,"d"); f.wr(abi.EFFECT_BOUND_BLOCK,ident(f,"b"))
    f.wr(abi.BLAME,"n"); f.wr(abi.FAULT,abi.ERROR["InvalidControlFlow"])
    yield out(f)

    f=Fn("tUse",("d","b","n","v"))
    f.set("producer",cell(f,VALUE_DEF,"v"))
    with when(f,f.eq("producer",0)): f.ret(0)
    f.set("ownerBlock",0); f.set("from",get(f,"v","block"))
    with when(f,f.ne("from",0)):
        f.set("ownerBlock",f.call("jGet",cell(f,BLOCK_NAMES,"d"),"from"))
    with when(f,f.ne(get(f,"v","node"),0)):
        f.set("ownerBlock",cell(f,NODE_BLOCK,"producer"))
        with when(f,f.eq("ownerBlock","b")):
            with when(f,f.eq(cell(f,TEMP_STATE,"producer"),0)):
                f.ret(f.call("tDominanceFailure","d","b","n","v"))
            f.ret(0)
    with when(f,f.eq("ownerBlock",0)): f.ret(0)
    with when(f,f.eq(cell(f,DFS_MARK,"b"),0)): f.ret(0)
    with when(f,f.eq(cell(f,DFS_MARK,"ownerBlock"),0)): f.ret(f.call("tDominanceFailure","d","b","n","v"))
    with when(f,f.ne(f.call("tAncestor","b","ownerBlock"),"ownerBlock")):
        f.ret(f.call("tDominanceFailure","d","b","n","v"))
    yield out(f)

    f=Fn("tFlowEmit",("d","entry","order"))
    vararr(f,"yes"); vararr(f,"no"); vararr(f,"rpo")
    for n in ("succ","pred","dom"): f.set(n,f.call("jObj"))
    with each(f,"order","b"): push(f,"rpo",ident(f,"b"))
    with each(f,get(f,body(f,"d"),"blocks"),"b"):
        f.set("id",ident(f,"b")); f.call("jPut","succ","id",cell(f,SUCCS,"b")); f.call("jPut","pred","id",cell(f,PREDS,"b"))
        with when(f,f.eq(cell(f,DFS_MARK,"b"),0)): push(f,"no","id")
        with when(f,f.ne(cell(f,DFS_MARK,"b"),0)):
            push(f,"yes","id"); f.set("parent",1)
            with when(f,f.ne("b","entry")): f.set("parent",ident(f,cell(f,DOM_PARENT,"b")))
            f.call("jPut","dom","id","parent")
    yield out(f,obj(f,entry=ident(f,"entry"),reachable="yes",unreachable="no",successors="succ",
                    predecessors="pred",immediateDominator="dom",reversePostorder="rpo"))

    f=Fn("tFlow",("d",))
    f.set("entry",f.call("jGet",cell(f,BLOCK_NAMES,"d"),get(f,body(f,"d"),"entry")))
    reject(f,f.ne(size(f,get(f,"entry","parameters")),0),"InvalidControlFlow","entry")
    f.set("post",f.call("tDFS","d","entry")); stop(f)
    f.set("n",size(f,"post")); vararr(f,"order"); f.label("reverse")
    with when(f,f.eq("n",0)): f.jump("doms")
    f.set("n",f.sub("n",1)); f.set("b",at(f,"post","n"))
    save(f,POST,"b",size(f,"order")); push(f,"order","b"); f.jump("reverse")
    f.label("doms"); f.call("tDoms","d","entry","order")
    with each(f,cell(f,NODES,"d"),"node"):
        with each(f,cell(f,ARG_VALUES,"node"),"v"):
            f.call("tUse","d",cell(f,NODE_BLOCK,"node"),"node","v"); stop(f)
        save(f,TEMP_STATE,"node",1)
    save(f,abi.FLOW,"d",f.call("tFlowEmit","d","entry","order"))
    yield out(f)
