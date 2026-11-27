"""Canonical Core0 procedures for declaration normalization, layouts and constants."""
from .type_helpers import *


def primitives():
    f=Fn("tFind",("arr","name"))
    with each(f,"arr","item"):
        with when(f,f.eq(ident(f,"item"),"name")): f.ret("item")
    yield out(f,0)

    f=Fn("tDecl",("module","name"))
    with each(f,declarations(f),"d"):
        with when(f,f.eq(ident(f,"d"),"name")):
            with when(f,f.eq(ident(f,cell(f,abi.OWNER,"d")),"module")): f.ret("d")
    yield out(f,0)

    f=Fn("tAddress",("addr",))
    f.ret(f.call("tDecl",get(f,"addr","module"),get(f,"addr","def")))
    yield f.done()

    f=Fn("tCount",("arr","value"))
    f.set("n",0)
    with each(f,"arr","v"):
        with when(f,eq(f,"v","value")): f.set("n",f.add("n",1))
    yield out(f,"n")

    f=Fn("tAddSize",("a","b","where"))
    result=f.op("u32.add.checked",f.value("a"),f.value("b"))
    from w2.tests import programs as c
    f.term("matchResult",result,[{"tag":"Ok","edge":c.edge("ok")},{"tag":"Overflow","edge":c.edge("bad")}])
    f.label("bad"); f.wr(abi.FAULT,abi.ERROR["LayoutLimit"]); f.wr(abi.BLAME,"where"); f.ret(0)
    f.label("ok",[c.param("z","U32")]); f.ret(c.bp("ok","z")); yield f.done()
    f=Fn("tMulSize",("a","b","where"))
    result=f.op("u32.mul.checked",f.value("a"),f.value("b"))
    f.term("matchResult",result,[{"tag":"Ok","edge":c.edge("ok")},{"tag":"Overflow","edge":c.edge("bad")}])
    f.label("bad"); f.wr(abi.FAULT,abi.ERROR["LayoutLimit"]); f.wr(abi.BLAME,"where"); f.ret(0)
    f.label("ok",[c.param("z","U32")]); f.ret(c.bp("ok","z")); yield f.done()
    f=Fn("tAlign",("n","align","where"))
    f.set("rem","n")
    f.label("test")
    f.branch(f.lt("rem","align"),"finish","choose")
    f.label("choose"); f.set("step","align")
    f.label("grow"); f.branch(f.le("step",f.sub("rem","step")),"double","reduce")
    f.label("double"); f.set("step",f.add("step","step")); f.jump("grow")
    f.label("reduce"); f.set("rem",f.sub("rem","step")); f.jump("test")
    f.label("finish")
    with when(f,f.eq("rem",0)): f.ret("n")
    yield out(f,f.call("tAddSize","n",f.sub("align","rem"),"where"))

    f=Fn("tHasRef",("type",))
    f.set("t","type"); f.label("look")
    with when(f,f.ne(get(f,"t","ref"),0)): f.ret(1)
    with when(f,f.eq(get(f,"t","array"),0)): f.ret(0)
    f.set("t",get(f,"t","element")); f.jump("look"); yield f.done()

    # Catalog facts use the exact sealed TypeID and retain specified error order.
    _,forms=catalog()
    f=Fn("tPayload",("form",))
    for row in forms:
        with when(f,f.eq("form",key(row["id"]))): f.ret(key(row["payload"]))
    yield out(f,0)
    f=Fn("tErrors",("form",))
    vararr(f,"errors")
    for row in forms:
        with when(f,f.eq("form",key(row["id"]))):
            for err in row["errors"]: push(f,"errors",key(err))
            f.ret("errors")
    yield out(f,"errors")


def normalize():
    f=Fn("tNormalize",("source",))
    f.set("type","source"); f.set("depth",0); f.label("descend")
    f.set("resolved",cell(f,abi.NORMAL,"type"))
    with when(f,f.ne("resolved",0)): f.jump("unwind")
    with when(f,f.eq(f.call("jKind","type"),abi.STRING)):
        f.set("resolved","type"); f.jump("cache")
    f.set("addr",get(f,"type","nominal"))
    with when(f,f.ne("addr",0)):
        f.set("d",f.call("tAddress","addr"))
        reject(f,f.eq("d",0),"MissingTarget","type")
        f.set("id",cell(f,abi.ID,"d"))
        f.set("resolved",obj(f,nominal=obj(f,project=at(f,"id",0),module=at(f,"id",1),**{"def":at(f,"id",2)})))
        f.jump("cache")
    with when(f,f.ne(get(f,"type","result"),0)):
        f.set("resolved","type"); f.jump("cache")
    reject(f,f.ge("depth",128),"ResourceLimit","type")
    save(f,STACK,"depth","type"); f.set("depth",f.add("depth",1))
    f.set("elem",get(f,"type","to"))
    with when(f,f.eq("elem",0)): f.set("elem",get(f,"type","element"))
    reject(f,f.eq("elem",0),"TypeMismatch","type")
    f.set("type","elem"); f.jump("descend")
    f.label("cache"); save(f,abi.NORMAL,"type","resolved")
    f.label("unwind")
    with when(f,f.eq("depth",0)): f.ret("resolved")
    f.set("depth",f.sub("depth",1)); f.set("type",cell(f,STACK,"depth"))
    f.set("r",f.call("jCopy","type"))
    f.branch(f.ne(get(f,"type","ref"),0),"ref","array")
    f.label("ref"); put(f,"r","to","resolved"); f.jump("done")
    f.label("array"); reject(f,f.ne(f.call("tHasRef","resolved"),0),"TypeMismatch","type")
    put(f,"r","element","resolved")
    f.label("done"); f.set("resolved","r"); f.jump("cache")
    yield f.done()

    # If a nominal dependency is still pending, align=0 requests another pass.
    f=Fn("tSize",("type","where"))
    f.set("t","type"); f.set("depth",0)
    f.label("down")
    for typ,n,a in (("Unit",0,1),("Bool",1,1),("U8",1,1),("U32",4,4)):
        with when(f,f.eq("t",key(typ))):
            f.set("bytes",n); f.set("al",a); f.jump("up")
    f.set("r",get(f,"t","result"))
    with when(f,f.ne("r",0)):
        f.set("bytes",8); f.set("al",4)
        with when(f,f.eq("r",key("U8.Overflow"))): f.set("bytes",4)
        f.jump("up")
    f.set("addr",get(f,"t","nominal"))
    with when(f,f.ne("addr",0)):
        f.set("d",f.call("tAddress","addr"))
        f.set("bytes",cell(f,DECL_SIZE,"d")); f.set("al",cell(f,DECL_ALIGN,"d")); f.jump("up")
    reject(f,f.ge("depth",128),"ResourceLimit","where")
    save(f,STACK,"depth","t"); f.set("depth",f.add("depth",1))
    f.set("child",get(f,"t","to"))
    with when(f,f.eq("child",0)): f.set("child",get(f,"t","element"))
    reject(f,f.eq("child",0),"TypeMismatch","where")
    f.set("t","child"); f.jump("down")
    f.label("up")
    with when(f,f.eq("depth",0)):
        f.wr(LAYOUT_ALIGN,"al"); f.ret("bytes")
    with when(f,f.eq("al",0)):
        f.wr(LAYOUT_ALIGN,0); f.ret(0)
    f.set("depth",f.sub("depth",1)); f.set("t",cell(f,STACK,"depth"))
    with when(f,f.ne(get(f,"t","ref"),0)):
        f.set("bytes",8); f.set("al",8); f.jump("up")
    f.set("bytes",f.call("tMulSize","bytes",num(f,get(f,"t","array")),"where"))
    stop(f); f.jump("up"); yield f.done()

    f=Fn("tNominalLayout",("d",))
    f.set("align",1); f.set("offset",0)
    with each(f,get(f,"d","fields"),"field"):
        f.set("t",f.call("tNormalize",get(f,"field","type"))); stop(f)
        reject(f,f.ne(f.call("tHasRef","t"),0),"TypeMismatch","field")
        f.set("size",f.call("tSize","t","field")); stop(f); f.set("a",f.rd(LAYOUT_ALIGN))
        with when(f,f.eq("a",0)): f.ret(0)
        with when(f,f.gt("a","align")): f.set("align","a")
        f.set("offset",f.call("tAddSize",f.call("tAlign","offset","a","field"),"size","field")); stop(f)
    save(f,DECL_SIZE,"d",f.call("tAlign","offset","align","d")); save(f,DECL_ALIGN,"d","align")
    yield out(f,1)

    f=Fn("tLayouts")
    f.set("left",0)
    with each(f,declarations(f),"d"):
        f.set("kind",get(f,"d","kind"))
        with when(f,f.eq("kind",key("enum"))):
            save(f,DECL_SIZE,"d",4); save(f,DECL_ALIGN,"d",4)
        with when(f,f.eq("kind",key("record"))): f.set("left",f.add("left",1))
    f.label("pass")
    with when(f,f.eq("left",0)): f.ret(0)
    f.set("before","left"); f.set("pending",0)
    with each(f,declarations(f),"d"):
        with when(f,f.eq(get(f,"d","kind"),key("record"))):
            with when(f,f.eq(cell(f,DECL_ALIGN,"d"),0)):
                f.set("pending","d")
                with when(f,f.ne(f.call("tNominalLayout","d"),0)): f.set("left",f.sub("left",1))
                stop(f)
    reject(f,f.eq("left","before"),"LayoutLimit","pending"); f.jump("pass")
    yield f.done()


def declarations_source():
    f=Fn("tParameters",("source",))
    vararr(f,"result")
    with each(f,"source","p"):
        f.set("item",f.call("jCopy","p"))
        f.set("t",f.call("tNormalize",get(f,"p","type"))); stop(f)
        f.call("tSize","t","p"); stop(f)
        put(f,"item","type","t"); push(f,"result","item")
    yield out(f,"result")

    f=Fn("tSignature",("d",))
    f.set("con",get(f,body(f,"d"),"contract")); f.set("row",f.call("jCopy","con"))
    put(f,"row","parameters",f.call("tParameters",get(f,"con","parameters"))); stop(f)
    f.set("res",f.call("tNormalize",get(f,"con","result"))); stop(f)
    reject(f,f.ne(f.call("tHasRef","res"),0),"TypeMismatch","con")
    f.call("tSize","res","con"); stop(f)
    put(f,"row","result","res"); save(f,abi.SIG,"d","row")
    yield out(f)

    f=Fn("tDataDeclaration",("d","kind"))
    f.set("row",obj(f,key=cell(f,abi.ID,"d"),kind="kind"))
    with when(f,f.eq("kind",key("record"))):
        put(f,"row","fields",f.call("tParameters",get(f,"d","fields")))
    with when(f,f.eq("kind",key("enum"))): put(f,"row","variants",get(f,"d","variants"))
    with when(f,f.eq("kind",key("static"))):
        f.set("t",f.call("tNormalize",get(f,"d","type"))); stop(f)
        reject(f,f.ne(f.call("tHasRef","t"),0),"TypeMismatch","d")
        f.set("sz",f.call("tSize","t","d")); stop(f)
        save(f,DECL_SIZE,"d","sz"); save(f,DECL_ALIGN,"d",f.rd(LAYOUT_ALIGN))
        put(f,"row","type","t"); put(f,"row","initial",get(f,"d","initial"))
    put(f,"row","size",f.call("jUint",cell(f,DECL_SIZE,"d")))
    put(f,"row","align",f.call("jUint",cell(f,DECL_ALIGN,"d")))
    push(f,f.rd(abi.ENV),"row")
    yield out(f)

    f=Fn("tDeclarations")
    f.wr(abi.ENV,f.call("jArr"))
    with each(f,declarations(f),"d"):
        f.set("kind",get(f,"d","kind"))
        f.branch(f.eq("kind",key("function")),"function","data")
        f.label("function"); f.call("tSignature","d"); f.jump("continue")
        f.label("data"); f.call("tDataDeclaration","d","kind"); f.jump("continue")
        f.label("continue"); stop(f)
    yield out(f)


def constants():
    f=Fn("tLiteral",("v",))
    for tag,typ in (("unit","Unit"),("bool","Bool"),("u8","U8"),("u32","U32")):
        with when(f,f.ne(get(f,"v",tag),0)): f.ret(key(typ))
    yield out(f,0)

    f=Fn("tConstItem",("v","t","sp"))
    f.set("count","sp"); f.set("items",get(f,"v","array"))
    with when(f,f.ne("items",0)):
        reject(f,f.eq(get(f,"t","array"),0),"TypeMismatch","v")
        reject(f,f.ne(num(f,get(f,"t","array")),size(f,"items")),"TypeMismatch","v")
        with each(f,"items","item"):
            reject(f,f.ge("count",900),"ResourceLimit","v")
            save(f,STACK,"count","item"); save(f,STACK_IDX,"count",get(f,"t","element"))
            f.set("count",f.add("count",1))
        f.ret("count")
    for kind in ("record","enum"):
        with when(f,f.ne(get(f,"v",kind),0)):
            f.set("d",f.call("tAddress",get(f,"v",kind)))
            reject(f,f.eq(get(f,"t","nominal"),0),"TypeMismatch","v")
            reject(f,f.ne("d",f.call("tAddress",get(f,"t","nominal"))),"TypeMismatch","v")
            reject(f,f.ne(get(f,"d","kind"),key(kind)),"TypeMismatch","v")
            if kind=="record":
                with each(f,get(f,"v","fields"),"pair"):
                    f.set("f",f.call("tFind",get(f,"d","fields"),get(f,"pair","field")))
                    reject(f,f.eq("f",0),"TypeMismatch","pair")
                    reject(f,f.ge("count",900),"ResourceLimit","v")
                    save(f,STACK,"count",get(f,"pair","value")); save(f,STACK_IDX,"count",cell(f,abi.NORMAL,get(f,"f","type")))
                    f.set("count",f.add("count",1))
            f.ret("count")
    f.set("form",get(f,"v","form"))
    with when(f,f.ne("form",0)):
        reject(f,f.ne(get(f,"t","result"),"form"),"TypeMismatch","v")
        with when(f,f.ne(get(f,"v","ok"),0)):
            save(f,STACK,"count",get(f,"v","ok")); save(f,STACK_IDX,"count",f.call("tPayload","form"))
            f.set("count",f.add("count",1))
        f.ret("count")
    reject(f,f.ne(f.call("tLiteral","v"),"t"),"TypeMismatch","v")
    yield out(f,"count")

    f=Fn("tStatic",("d",))
    f.wr(STACK,get(f,"d","initial")); f.wr(STACK_IDX,cell(f,abi.NORMAL,get(f,"d","type")))
    f.set("count",1); f.label("next")
    with when(f,f.eq("count",0)): f.ret(0)
    f.set("i",f.sub("count",1))
    f.set("count",f.call("tConstItem",cell(f,STACK,"i"),cell(f,STACK_IDX,"i"),"i")); stop(f)
    f.jump("next"); yield f.done()
