"""Independent W7 numeric subject. Data tables hold only operands, never expected answers."""
from random import Random

from w2.tests import programs as c
from w5.tests import numeric as n
from w6.number_inputs import cases as previous_cases

MAX=2**32-1
SEEDS=(371501,371502,371503,371504)
COUNT=440
OPS=("add","sub","mul","narrow","widen","chain")
CMP=("eq","ne","lt","le","gt","ge")
PARAMETERS=[c.param("a","U32"),c.param("b","U32")]


def operands():
    arithmetic,comparisons=previous_cases()
    used={tuple(xs) for _,xs in [*arithmetic,*n.vectors()] if len(xs)==2}
    used.update((a,b) for _,a,b in comparisons)
    # This prefix demonstrates a late error, an early error whose ideal final value fits,
    # and success; the three mandatory examples are kept regardless of historic coverage.
    result=[(1,0),(2**31,2),(5,2)]
    used.update(result)
    for seed in SEEDS:
        rng=Random(seed)
        added=0
        while added<COUNT:
            category=added%8
            if category==0: a,b=rng.getrandbits(32),rng.getrandbits(32)
            elif category==1: a,b=rng.randrange(2**16),rng.randrange(2**16)
            elif category==2: a,b=MAX-rng.randrange(2**20),rng.randrange(2**20)
            elif category==3: a,b=rng.randrange(512),rng.getrandbits(32)
            elif category==4: a,b=rng.randrange(2**30,2**31+1),rng.randrange(1,5)
            elif category==5: a,b=rng.getrandbits(32),0
            elif category==6: a=rng.getrandbits(32); b=a
            else: a,b=rng.randrange(2**31-1024,2**31+1024),rng.randrange(2**31-1024,2**31+1024)
            if (a,b) not in used:
                result.append((a,b));used.add((a,b));added+=1
    return result


def checked_functions():
    rules=[("add","u32.add.checked","U32.Overflow"),("sub","u32.sub.checked","U32.Underflow"),
           ("mul","u32.mul.checked","U32.Overflow"),("narrow","u32.convert.exact","U8.OutOfRange")]
    pure=[]
    for name,op,form in rules:
        args=[c.p("a")] if name=="narrow" else [c.p("a"),c.p("b")]
        pure.append(c.linear(name,PARAMETERS[:len(args)],{"result":form},[c.n("local",op,*args)],c.ret(c.v("local"))))
    pure.append(c.linear("widen",[c.param("x","U8")],"U32",[c.n("wide","u8.widen",c.p("x"))],c.ret(c.v("wide"))))
    form="U32.Overflow.Underflow"
    def forward(node,error,block):
        return c.n("forward"+node,"result.propagate",c.v(node),c.edge(block),[{"from":error,"to":error}])
    pure.append(c.fn("chain",PARAMETERS,{"result":form},[
        c.block("start",[c.call("product","mul",c.p("a"),c.p("b"))],forward("product","Overflow","multiplyOk")),
        c.block("multiplyOk",[c.call("difference","sub",c.bp("multiplyOk","p"),c.p("a"))],forward("difference","Underflow","done"),
                [c.param("p","U32")]),
        c.block("done",[c.n("answer","result.ok",form,c.bp("done","v"))],c.ret(c.v("answer")),[c.param("v","U32")])]))
    for name in CMP:
        pure.append(c.fn(name,PARAMETERS,"U8",[
            c.block("begin",[c.n("condition","u32."+name,c.p("a"),c.p("b"))],
                    c.n("select","condbr",c.v("condition"),c.edge("yes"),c.edge("no"))),
            c.block("yes",[],c.ret(n.u8(1),"trueValue")),c.block("no",[],c.ret(n.u8(0),"falseValue"))]))
    return pure


def emitters():
    result=n.word_writer()
    # emitWord communicates the entire observed U32, using only Core0 scalar operations.
    for i,name in enumerate(OPS,1):
        args=[c.p("a"),c.p("b")]; params=PARAMETERS; result_type="U32"
        if name=="narrow":
            params=params[:1];args=args[:1];result_type="U8"
        elif name=="widen":
            params=[c.param("x","U8")];args=[c.p("x")]
        call=c.call("tested","b."+name,*args,imported=True)
        def output(site,tag,value):
            return [c.call("site"+str(tag),"emitByte",n.u8(site)),
                    c.call("tag"+str(tag),"emitByte",n.u8(tag)),
                    c.call("word"+str(tag),"emitWord",value)]
        if name=="widen":
            blocks=[c.block("entry",[call,*output(0,0,c.v("tested"))],c.unit())]
        else:
            errors={"sub":[("Underflow",2)],"narrow":[("OutOfRange",3)],"chain":[("Overflow",1),("Underflow",2)]}.get(name,[("Overflow",1)])
            payload=c.bp("ok","value")
            extend=[c.n("extend","u8.widen",payload)] if result_type=="U8" else []
            blocks=[c.block("entry",[call],n.match("unpack",c.v("tested"),[("Ok","ok"),*((err,err) for err,_ in errors)])),
                    c.block("ok",[*extend,*output(0,0,c.v("extend") if extend else payload)],c.unit("success"),[c.param("value",result_type)])]
            for err,tag in errors:
                site=tag if name=="chain" else i
                blocks.append(c.block(err,output(site,tag,n.u32(0)),c.unit("error"+str(tag))))
        result.append(c.fn("run"+name,params,"Unit",blocks,effects=n.EMIT))
    return result


def subject(pid,rows):
    math=checked_functions()
    provider=c.mod("math",math,[f["id"] for f in math])
    app=emitters()
    for name,arr,typ in (("xs",[n.u32(a) for a,_ in rows],"U32"),("ys",[n.u32(b) for _,b in rows],"U32"),
                         ("bytesIn",[n.u8(a%256) for a,_ in rows],"U8")):
        app.append({"id":name,"name":name,"kind":"static","visibility":"private","type":{"array":len(arr),"element":typ},"initial":{"array":arr}})
    idx=c.bp("scan","i")
    a,b,byte=c.bp("getB","a"),c.bp("getByte","b"),c.bp("run","byte")
    calls=[]
    for name in OPS:
        args=[byte] if name=="widen" else [a] if name=="narrow" else [a,b]
        calls.append(c.call("case"+name,"run"+name,*args))
    for name in CMP:
        calls.extend([c.call("cmp"+name,"b."+name,a,b,imported=True),c.call("out"+name,"emitByte",c.v("cmp"+name))])
    blocks=[c.block("entry",[c.n("table"+key,"static.place",{"module":"app","def":key}) for key in ("xs","ys","bytesIn")],c.br("first","scan",n.u32(0))),
            c.block("scan",[],c.n("getA","array.read",c.v("tablexs"),idx,c.edge("getB"),c.edge("end")),[c.param("i","U32")]),
            c.block("getB",[],c.n("readB","array.read",c.v("tableys"),idx,c.edge("getByte"),c.edge("bad")),[c.param("a","U32")]),
            c.block("getByte",[],c.n("readByte","array.read",c.v("tablebytesIn"),idx,c.edge("run"),c.edge("bad")),[c.param("b","U32")]),
            c.block("run",[*calls,c.n("plusOne","u32.add.checked",idx,n.u32(1))],n.match("iteration",c.v("plusOne"),[("Ok","scan"),("Overflow","bad")]),
                    [c.param("byte","U8")]),
            c.block("end",[],c.ret(n.u8(0),"finished")),c.block("bad",[],c.ret(n.u8(95),"badIndex"))]
    app.append(c.fn("main",[],"U8",blocks,effects=n.EMIT))
    return c.package(pid,[provider,c.mod("app",app,imports=[c.link(pid,provider,f["id"]) for f in math])],entry="main",ports=["stdout.bytes/1"])
