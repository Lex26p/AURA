"""Native W2 operation judgements; each Core0 procedure owns a semantic rule family."""
from .type_helpers import *


def values():
    f=Fn("tMismatch",("where","rule","expected","actual"))
    with when(f,f.eq(f.rd(abi.FAULT),0)):
        f.wr(abi.FAULT_RULE,"rule"); f.wr(abi.FAULT_EXPECTED,"expected"); f.wr(abi.FAULT_ACTUAL,"actual")
        f.wr(abi.BLAME,"where"); f.wr(abi.FAULT,abi.ERROR["TypeMismatch"])
    yield out(f)

    f=Fn("tValue",("v",))
    f.set("src",cell(f,VALUE_DEF,"v"))
    with when(f,f.eq("src",0)): f.ret(f.call("tLiteral","v"))
    with when(f,f.ne(get(f,"v","node"),0)): f.ret(get(f,cell(f,abi.JUDG,"src"),"type"))
    yield out(f,cell(f,abi.NORMAL,get(f,"src","type")))

    f=Fn("tRegion",("v",))
    f.set("src",cell(f,VALUE_DEF,"v")); f.set("type",f.call("tValue","v"))
    with when(f,f.ne(get(f,"type","ref"),0)): f.ret(get(f,"type","region"))
    with when(f,f.ne(get(f,"type","place"),0)): f.ret(cell(f,PLACE_REGION,"src"))
    with when(f,f.ne(get(f,"v","block"),0)):
        f.ret(f.call("jStrCat",f.call("jStrCat",f.call("jStrCat",key("@block:"),get(f,"v","block")),key("/")),get(f,"v","param")))
    with when(f,f.ne(get(f,"v","param"),0)): f.ret(f.call("jStrCat",key("@param:"),get(f,"v","param")))
    yield out(f,f.call("jStrCat",key("@"),get(f,"v","node")))

    f=Fn("tWritable",("v",))
    f.set("t",f.call("tValue","v"))
    with when(f,f.ne(get(f,"t","ref"),0)):
        with when(f,f.eq(get(f,"t","ref"),key("write"))): f.ret(1)
        f.ret(0)
    with when(f,f.ne(get(f,"t","place"),0)): f.ret(cell(f,PLACE_WRITE,cell(f,VALUE_DEF,"v")))
    yield out(f,1)

    f=Fn("tPlace",("v","write","owner"))
    f.set("t",f.call("tValue","v")); f.set("target",get(f,"t","to"))
    with when(f,f.eq("target",0)): f.set("target",get(f,"t","place"))
    with when(f,f.eq("target",0)):
        reject(f,f.eq("owner",0),"TypeMismatch","v")
        reject(f,f.eq(cell(f,VALUE_DEF,"v"),0),"TypeMismatch","v")
        f.set("target","t")
    with when(f,f.ne("write",0)):
        reject(f,f.eq(f.call("tWritable","v"),0),"IllegalWrite","v")
    yield out(f,"target")

    f=Fn("tCompatible",("d","want","got","bound","map","where","rule"))
    f.set("a","want"); f.set("b","got"); f.label("loop")
    f.set("left",get(f,"a","ref")); f.set("right",get(f,"b","ref"))
    with when(f,f.eq("left",0)): f.jump("end")
    with when(f,f.eq("right",0)): f.jump("end")
    reject(f,f.ne("left","right"),"TypeMismatch","where")
    f.set("formal",get(f,"a","region"))
    with when(f,f.ne("map",0)): f.set("formal",f.call("jGet","map","formal"))
    f.set("actual",get(f,"b","region")); f.set("origin",f.call("jGet","bound","formal"))
    with when(f,f.eq("origin",0)):
        f.set("origin","formal")
        with when(f,f.ne(f.call("jPrefix","actual",key("@")),0)):
            with when(f,f.eq(f.call("jGet",cell(f,BLOCK_FUNC,"d"),"formal"),0)): f.set("origin","actual")
        f.call("jPut","bound","formal","origin")
    reject(f,neq(f,"origin","actual"),"TypeMismatch","where")
    f.set("a",get(f,"a","to")); f.set("b",get(f,"b","to")); f.jump("loop")
    f.label("end")
    with when(f,neq(f,"a","b")): f.ret(f.call("tMismatch","where","rule","a","b"))
    yield out(f)

    f=Fn("tEdge",("n","edge","payload"))
    f.set("d",cell(f,NODE_FUNC,"n"))
    f.set("params",get(f,cell(f,EDGE_DEST,"edge"),"parameters")); f.set("args",get(f,"edge","args"))
    f.set("offset",0); f.set("bindings",f.call("jObj"))
    with when(f,f.ne("payload",0)):
        reject(f,f.eq(size(f,"params"),0),"TypeMismatch","edge")
        f.call("tCompatible","d",cell(f,abi.NORMAL,get(f,at(f,"params",0),"type")),"payload","bindings",0,"n",key("edge operand type"))
        stop(f); f.set("offset",1)
    reject(f,f.ne(size(f,"params"),f.add(size(f,"args"),"offset")),"TypeMismatch","edge")
    with each(f,"args","v",index="i"):
        f.set("p",at(f,"params",f.add("i","offset")))
        f.call("tCompatible","d",cell(f,abi.NORMAL,get(f,"p","type")),f.call("tValue","v"),"bindings",0,"n",key("edge operand type")); stop(f)
    yield out(f)

    f=Fn("tIntrinsic",("op",))
    ops,_=catalog(); groups={}
    for op in ops:
        err=tuple(op["errors"])
        if err: groups.setdefault(err,[]).append(op["opID"])
    vararr(f,"errors")
    for i,(errors,names) in enumerate(groups.items()):
        for s in names:
            with when(f,f.eq("op",key(s))): f.jump("e"+str(i))
    f.ret("errors")
    for i,(errors,_) in enumerate(groups.items()):
        f.label("e"+str(i))
        for e in errors: push(f,"errors",key(e))
        f.ret("errors")
    yield f.done()

    f=Fn("tFact",("n",))
    vararr(f,"operands")
    with each(f,cell(f,ARG_VALUES,"n"),"v"):
        f.set("t",f.call("tValue","v"))
        reject(f,f.eq("t",0),"InvalidControlFlow","n")
        push(f,"operands",obj(f,value="v",type="t"))
    f.set("row",obj(f,type=1,operands="operands",errors=f.call("tIntrinsic",get(f,"n","op")),callee=1))
    save(f,abi.JUDG,"n","row")
    yield out(f,"row")


def data_ops():
    f=Fn("tNumeric",("n",))
    f.set("op",get(f,"n","op")); f.set("args",get(f,"n","args")); ops,forms=catalog()
    ids={s["id"] for s in forms}; groups={}
    for row in ops:
        if row["opID"].startswith(("u8.","u32.")):
            groups.setdefault((tuple(row["inputs"]),row["result"]),[]).append(row["opID"])
    for i,(shape,names) in enumerate(groups.items()):
        for s in names:
            with when(f,f.eq("op",key(s))): f.jump("rule"+str(i))
    reject(f,f.eq("n","n"),"UnknownRequiredOp","n"); f.ret(0)
    for i,((inputs,result),_) in enumerate(groups.items()):
        f.label("rule"+str(i))
        for j,t in enumerate(inputs):
            operand=at(f,"args",j)
            require_type(f,key(t),f.call("tValue",operand),operand,"exact numeric operand type")
        f.ret(obj(f,result=key(result)) if result in ids else key(result))
    yield f.done()

    f=Fn("tPlaceOp",("n","op","args"))
    f.set("v",at(f,"args",0))
    with when(f,f.eq("op",key("stack.place"))):
        f.set("t",f.call("tNormalize","v")); stop(f)
        f.set("bytes",f.call("tSize","t","n")); stop(f); f.set("d",cell(f,NODE_FUNC,"n"))
        f.set("frame",f.call("tAddSize",f.call("tAlign",cell(f,abi.LOCAL,"d"),f.rd(LAYOUT_ALIGN),"n"),"bytes","n")); stop(f)
        reject(f,f.gt("frame",1048576),"LayoutLimit","n"); save(f,abi.LOCAL,"d","frame")
        save(f,PLACE_REGION,"n",f.call("jStrCat",key("@"),ident(f,"n"))); save(f,PLACE_WRITE,"n",1)
        f.ret(obj(f,place="t"))
    with when(f,f.eq("op",key("static.place"))):
        f.set("d",f.call("tAddress","v")); f.set("id",cell(f,abi.ID,"d"))
        f.set("s",f.call("jStrCat",key("@static:"),at(f,"id",0)))
        for i in (1,2): f.set("s",f.call("jStrCat",f.call("jStrCat","s",key("/")),at(f,"id",i)))
        save(f,PLACE_REGION,"n","s"); save(f,PLACE_WRITE,"n",0)
        f.ret(obj(f,place=cell(f,abi.NORMAL,get(f,"d","type"))))
    f.set("t",f.call("tValue","v"))
    for s in ("copy","move"):
        with when(f,f.eq("op",key(s))):
            with when(f,f.ne(get(f,"t","place"),0)): f.set("t",get(f,"t","place"))
            if s=="copy": reject(f,f.eq(get(f,"t","ref"),key("write")),"TypeMismatch","n")
            f.ret("t")
    with when(f,f.eq("op",key("borrow.end"))):
        reject(f,f.eq(get(f,"t","ref"),0),"TypeMismatch","n"); f.ret(key("Unit"))
    for s,write in (("borrow.write",1),("borrow.read",0)):
        with when(f,f.eq("op",key(s))):
            f.set("to",f.call("tPlace","v",write,1)); stop(f)
            f.set("region",f.call("tRegion","v")); save(f,PLACE_REGION,"n","region"); save(f,PLACE_WRITE,"n",write)
            f.ret(obj(f,ref=key("write" if write else "read"),region="region",to="to"))
    with when(f,f.eq("op",key("ref.load"))):
        f.set("to",f.call("tPlace","v",0,0)); stop(f)
        reject(f,f.eq(get(f,"to","ref"),key("write")),"TypeMismatch","n"); f.ret("to")
    # ref.store
    f.set("to",f.call("tPlace","v",1,0)); stop(f)
    with when(f,f.ne(get(f,"to","ref"),0)):
        f.set("region",f.call("tRegion","v"))
        reject(f,f.eq(f.call("jPrefix","region",key("@")),0),"TypeMismatch","n")
        reject(f,f.ne(f.call("jPrefix","region",key("@static:")),0),"TypeMismatch","n")
    f.set("stored",at(f,"args",1))
    f.call("tCompatible",cell(f,NODE_FUNC,"n"),"to",f.call("tValue","stored"),f.call("jObj"),0,"stored",key("stored value type"))
    yield out(f,key("Unit"))

    f=Fn("tAggregate",("n","op","args"))
    f.set("first",at(f,"args",0)); f.set("second",at(f,"args",1))
    with when(f,f.eq("op",key("array.make"))):
        f.set("t",f.call("tNormalize","first")); stop(f); f.call("tSize","t","n"); stop(f)
        reject(f,f.eq(get(f,"t","array"),0),"TypeMismatch","n")
        reject(f,f.ne(num(f,get(f,"t","array")),size(f,"second")),"TypeMismatch","n")
        with each(f,"second","v"): reject(f,neq(f,f.call("tValue","v"),get(f,"t","element")),"TypeMismatch","v")
        f.ret("t")
    with when(f,f.eq("op",key("record.field"))):
        f.set("t",f.call("tPlace","first",0,1)); stop(f)
        f.set("decl",f.call("tAddress",get(f,"t","nominal")))
        reject(f,f.ne(get(f,"decl","kind"),key("record")),"TypeMismatch","n")
        f.set("field",f.call("tFind",get(f,"decl","fields"),"second"))
        reject(f,f.eq("field",0),"TypeMismatch","n")
        save(f,PLACE_REGION,"n",f.call("tRegion","first")); save(f,PLACE_WRITE,"n",f.call("tWritable","first"))
        f.ret(obj(f,place=cell(f,abi.NORMAL,get(f,"field","type"))))
    f.set("t",f.call("tNormalize","first")); stop(f)
    f.set("decl",f.call("tAddress",get(f,"t","nominal"))); reject(f,f.eq("decl",0),"TypeMismatch","n")
    with when(f,f.eq("op",key("record.make"))):
        reject(f,f.ne(get(f,"decl","kind"),key("record")),"TypeMismatch","n")
        with each(f,"second","pair"):
            f.set("field",f.call("tFind",get(f,"decl","fields"),get(f,"pair","field")))
            reject(f,neq(f,cell(f,abi.NORMAL,get(f,"field","type")),f.call("tValue",get(f,"pair","value"))),"TypeMismatch","pair")
        f.ret("t")
    reject(f,f.ne(get(f,"decl","kind"),key("enum")),"TypeMismatch","n")
    reject(f,f.eq(f.call("tCount",get(f,"decl","variants"),"second"),0),"BadVariant","n")
    yield out(f,"t")


def control_ops():
    f=Fn("tArrayEdge",("n","op","args"))
    f.set("write",0)
    with when(f,f.eq("op",key("array.write"))): f.set("write",1)
    f.set("t",f.call("tPlace",at(f,"args",0),"write",1)); stop(f)
    reject(f,f.eq(get(f,"t","array"),0),"TypeMismatch","n")
    reject(f,f.ne(f.call("tValue",at(f,"args",1)),key("U32")),"TypeMismatch","n")
    f.set("payload",get(f,"t","element")); f.set("i",2)
    with when(f,f.ne("write",0)):
        reject(f,neq(f,f.call("tValue",at(f,"args",2)),"payload"),"TypeMismatch","n")
        f.set("payload",0); f.set("i",3)
    f.call("tEdge","n",at(f,"args","i"),"payload"); stop(f)
    f.call("tEdge","n",at(f,"args",f.add("i",1)),0)
    yield out(f,1)

    f=Fn("tMatch",("n","op","args"))
    f.set("t",f.call("tValue",at(f,"args",0))); f.set("cases",at(f,"args",1)); f.set("payload",0)
    f.branch(f.eq("op",key("enum.match")),"enum","result")
    f.label("enum"); f.set("decl",f.call("tAddress",get(f,"t","nominal")))
    reject(f,f.ne(get(f,"decl","kind"),key("enum")),"TypeMismatch","n")
    f.set("variants",get(f,"decl","variants")); f.jump("check")
    f.label("result"); f.set("form",get(f,"t","result")); reject(f,f.eq("form",0),"TypeMismatch","n")
    f.set("variants",f.call("tErrors","form")); push(f,"variants",key("Ok"))
    f.set("payload",f.call("tPayload","form")); f.jump("check")
    f.label("check")
    reject(f,f.ne(size(f,"variants"),size(f,"cases")),"IncompleteMatch","n")
    f.set("seen",f.call("jObj"))
    with each(f,"cases","case"):
        f.set("tag",get(f,"case","tag"))
        reject(f,f.eq(f.call("tCount","variants","tag"),0),"IncompleteMatch","case")
        reject(f,f.ne(f.call("jGet","seen","tag"),0),"IncompleteMatch","case")
        f.call("jPut","seen","tag",1); f.set("give",0)
        with when(f,f.eq("tag",key("Ok"))): f.set("give","payload")
        f.call("tEdge","n",get(f,"case","edge"),"give"); stop(f)
    yield out(f,1)

    f=Fn("tPropagate",("n","args","fact"))
    f.set("d",cell(f,NODE_FUNC,"n")); f.set("src",get(f,f.call("tValue",at(f,"args",0)),"result"))
    f.set("dst",get(f,get(f,cell(f,abi.SIG,"d"),"result"),"result"))
    reject(f,f.eq("src",0),"TypeMismatch","n"); reject(f,f.eq("dst",0),"TypeMismatch","n")
    f.set("inputs",f.call("tErrors","src")); f.set("outputs",f.call("tErrors","dst")); f.set("mappings",at(f,"args",2))
    reject(f,f.ne(size(f,"inputs"),size(f,"mappings")),"IncompleteMatch","n")
    vararr(f,"got"); f.set("seen",f.call("jObj"))
    with each(f,"mappings","pair"):
        f.set("from",get(f,"pair","from")); f.set("to",get(f,"pair","to"))
        reject(f,f.eq(f.call("tCount","inputs","from"),0),"IncompleteMatch","pair")
        reject(f,f.ne(f.call("jGet","seen","from"),0),"IncompleteMatch","pair")
        f.call("jPut","seen","from",1)
        reject(f,f.eq(f.call("tCount","outputs","to"),0),"BadTag","pair"); push(f,"got","to")
    vararr(f,"err")
    with each(f,"outputs","code"):
        with when(f,f.ne(f.call("tCount","got","code"),0)): push(f,"err","code")
    put(f,"fact","errors","err"); f.call("tEdge","n",at(f,"args",1),f.call("tPayload","src"))
    yield out(f,1)

    f=Fn("tControl",("n","op","args","fact"))
    f.set("d",cell(f,NODE_FUNC,"n"))
    with when(f,f.eq("op",key("br"))): f.call("tEdge","n",at(f,"args",0),0); f.ret(1)
    with when(f,f.eq("op",key("condbr"))):
        operand=at(f,"args",0)
        require_type(f,key("Bool"),f.call("tValue",operand),operand,"branch condition")
        f.call("tEdge","n",at(f,"args",1),0); stop(f)
        f.call("tEdge","n",at(f,"args",2),0); f.ret(1)
    f.set("given",key("Unit"))
    with when(f,f.eq("op",key("return"))): f.set("given",f.call("tValue",at(f,"args",0)))
    require_type(f,get(f,cell(f,abi.SIG,"d"),"result"),"given","n","declared return type")
    yield out(f,1)

    f=Fn("tResultPort",("n","op","args","fact"))
    f.set("first",at(f,"args",0)); f.set("item",at(f,"args",1))
    with when(f,f.eq("op",key("port.emit034"))):
        reject(f,f.ne(get(f,f.call("tValue","first"),"result"),key("U8.Overflow")),"TypeMismatch","n")
        f.ret(key("Unit"))
    with when(f,f.eq("op",key("port.write"))):
        f.set("t",f.call("tPlace","first",0,1)); stop(f)
        reject(f,f.ne(get(f,"t","element"),key("U8")),"TypeMismatch","n")
        f.ret(obj(f,result=key("U32.ShortWrite.WriteFailure")))
    with when(f,f.eq("op",key("result.ok"))):
        reject(f,f.ne(f.call("tPayload","first"),f.call("tValue","item")),"TypeMismatch","n")
    with when(f,f.eq("op",key("result.err"))):
        reject(f,f.eq(f.call("tCount",f.call("tErrors","first"),"item"),0),"BadTag","n")
        vararr(f,"errors"); push(f,"errors","item"); put(f,"fact","errors","errors")
    yield out(f,obj(f,result="first"))


def calls():
    f=Fn("tCallee",("d","target"))
    f.set("owner",cell(f,abi.OWNER,"d")); f.set("local",get(f,"target","local"))
    with when(f,f.ne("local",0)): f.ret(f.call("tDecl",ident(f,"owner"),"local"))
    f.set("binding",get(f,"target","binding")); f.set("id",cell(f,abi.ID,"d"))
    with each(f,get(f,get(f,f.rd(abi.ROOT),"importGraph"),"edges"),"edge"):
        with when(f,f.eq(get(f,"edge","binding"),"binding")):
            f.set("from",get(f,"edge","from"))
            with when(f,f.eq(at(f,"from",0),at(f,"id",0))):
                with when(f,f.eq(at(f,"from",1),at(f,"id",1))):
                    f.ret(f.call("tDecl",at(f,get(f,"edge","to"),1),get(f,"edge","definition")))
    yield out(f,0)
    f=Fn("tCall",("n","args","fact"))
    f.set("d",cell(f,NODE_FUNC,"n")); f.set("callee",f.call("tCallee","d",at(f,"args",0)))
    reject(f,f.eq("callee",0),"MissingTarget","n")
    save(f,CALLEE,"n","callee"); put(f,"fact","callee",cell(f,abi.ID,"callee"))
    f.set("sig",cell(f,abi.SIG,"callee")); f.set("regions",get(f,"sig","regions"))
    f.set("pairs",at(f,"args",1)); reject(f,f.ne(size(f,"regions"),size(f,"pairs")),"TypeMismatch","n")
    f.set("map",f.call("jObj")); f.set("bound",f.call("jObj"))
    with each(f,"pairs","pair"):
        f.set("formal",get(f,"pair","formal")); reject(f,f.eq(f.call("tCount","regions","formal"),0),"TypeMismatch","n")
        reject(f,f.ne(f.call("jGet","map","formal"),0),"TypeMismatch","n")
        f.call("jPut","map","formal",get(f,"pair","actual"))
    f.set("vals",at(f,"args",2)); f.set("params",get(f,"sig","parameters"))
    reject(f,f.ne(size(f,"vals"),size(f,"params")),"TypeMismatch","n")
    with each(f,"vals","v",index="i"):
        f.call("tCompatible","d",get(f,at(f,"params","i"),"type"),f.call("tValue","v"),"bound","map","v",key("ordered call argument type")); stop(f)
    with each(f,"pairs","pair"):
        f.set("actual",get(f,"pair","actual")); f.set("region",f.call("jGet","bound","actual"))
        with when(f,f.ne("region",0)): f.call("jPut","map",get(f,"pair","formal"),"region")
    put(f,"fact","regionMap","map"); f.set("t",get(f,"sig","result")); f.set("form",get(f,"t","result"))
    with when(f,f.ne("form",0)): put(f,"fact","errors",f.call("tErrors","form"))
    yield out(f,"t")
