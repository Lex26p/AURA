"""Twelve source-level projects for W5, each with a zero-argument U8 entry."""
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w2.tests import programs as c

def u8(x):return {"u8":x}
def u32(x):return {"u32":x}
def ascii_bytes(text):return [u8(b) for b in text]

def arm(tag, target):
    return {"tag":tag,"edge":c.edge(target)}

def match(node,value,*arms):
    return c.n(node,"matchResult",value,[arm(tag,block) for tag,block in arms])

def unitless_main(nodes,value,**kwargs):
    return c.linear("run",[],"U8",nodes,c.ret(value),**kwargs)

def checked_byte(nodes, result_id, errors):
    arms=[("Ok","value")]+[(tag,"fail") for tag in errors]
    return [c.block("entry",nodes,match("route",c.v(result_id),*arms)),
            c.block("value",[],c.ret(c.bp("value","byte"),"pass"),[c.param("byte","U8")]),
            c.block("fail",[],c.ret(u8(253),"fallback"))]

def hello():
    return c.one("w5hello",[unitless_main([],u8(0))])

def arithmetic():
    # A 32-bit product exceeds the U8 domain before the exact subtraction.
    blocks=[c.block("entry",[c.n("product","u32.mul.checked",u32(46001),u32(271))],
                    match("first",c.v("product"),("Ok","subtract"),("Overflow","bad"))),
            c.block("subtract",[c.n("delta","u32.sub.checked",c.bp("subtract","total"),u32(12466210))],
                    match("second",c.v("delta"),("Ok","narrow"),("Underflow","bad")),[c.param("total","U32")]),
            c.block("narrow",[c.n("byte","u32.convert.exact",c.bp("narrow","rem"))],
                    match("third",c.v("byte"),("Ok","finish"),("OutOfRange","bad")),[c.param("rem","U32")]),
            c.block("finish",[c.n("plus","u8.add.checked",c.bp("finish","low"),u8(12))],
                    match("fourth",c.v("plus"),("Ok","value"),("Overflow","bad")),[c.param("low","U8")]),
            c.block("value",[],c.ret(c.bp("value","out"),"passed"),[c.param("out","U8")]),
            c.block("bad",[],c.ret(u8(251),"unexpected"))]
    return c.one("w5arithmetic",[c.fn("run",[],"U8",blocks)])

def branch():
    blocks=[c.block("entry",[c.n("boundary","u32.ge",c.p("n"),u32(0x80000000))],
                    c.n("fork","condbr",c.v("boundary"),c.edge("large"),c.edge("small"))),
            c.block("large",[],c.ret(u8(107),"above")),c.block("small",[],c.ret(u8(39),"below"))]
    choose=c.fn("choose",[c.param("n","U32")],"U8",blocks)
    ops=[c.call("left","choose",u32(0x7FFFFFFF)),c.call("right","choose",u32(0x80000000)),
         c.n("sum","u8.add.checked",c.v("left"),c.v("right"))]
    return c.one("w5branch",[choose,c.fn("run",[],"U8",checked_byte(ops,"sum",["Overflow"]))])

def loop():
    blocks=[c.block("entry",[],c.br("start","test",u8(1))),
            c.block("test",[c.n("repeat","u8.lt",c.bp("test","i"),u8(13))],
                    c.n("decide","condbr",c.v("repeat"),c.edge("body"),c.edge("end")),[c.param("i","U8")]),
            c.block("body",[c.n("step","u8.add.checked",c.bp("test","i"),u8(3))],
                    match("increment",c.v("step"),("Ok","back"),("Overflow","bad"))),
            c.block("back",[],c.br("continue","test",c.bp("back","next")),[c.param("next","U8")]),
            c.block("end",[],c.ret(c.bp("test","i"),"complete")),
            c.block("bad",[],c.ret(u8(252),"failed"))]
    return c.one("w5loop",[c.fn("run",[],"U8",blocks)])

def functions():
    node=c.n("increased","u8.add.checked",c.p("v"),u8(7))
    lift=c.fn("lift",[c.param("v","U8")],"U8",checked_byte([node],"increased",["Overflow"]))
    ops=[c.call("first","lift",c.p("x")),c.call("second","lift",c.v("first"))]
    twice=c.linear("twice",[c.param("x","U8")],"U8",ops,c.ret(c.v("second")))
    return c.one("w5functions",[lift,twice,unitless_main([c.call("route","twice",u8(40))],c.v("route"))])

def modules():
    signature=[c.param("a"+str(i),"U32") for i in range(9)]
    gate=c.n("order","u32.gt",c.p("a6"),c.p("a7"))
    select=c.fn("select",signature,"U32",[
        c.block("entry",[gate],c.n("decision","condbr",c.v("order"),c.edge("take"),c.edge("fallback"))),
        c.block("take",[],c.ret(c.p("a8"),"chosen")),c.block("fallback",[],c.ret(c.p("a0"),"other"))])
    tag=c.fn("tag",[c.param("x","U32")],"U8",[
        c.block("entry",[c.n("check","u32.eq",c.p("x"),u32(0xD213E57B))],
                c.n("fork","condbr",c.v("check"),c.edge("valid"),c.edge("other"))),
        c.block("valid",[],c.ret(u8(193),"success")),c.block("other",[],c.ret(u8(84),"mismatch"))])
    provider=c.mod("selector",[select,tag],["select","tag"])
    args=[2,41,99,81,65,102,0x92000001,0x21000001,0xD213E57B]
    operations=[c.call("saved","b.tag",u32(0),imported=True),
                c.call("word","b.select",*[u32(x) for x in args],imported=True),
                c.call("label","b.tag",c.v("word"),imported=True),
                c.n("difference","u8.sub.checked",c.v("label"),c.v("saved"))]
    main=c.mod("app",[c.fn("run",[],"U8",checked_byte(operations,"difference",["Underflow"]))],
               imports=[c.link("w5modules",provider,k) for k in ("select","tag")])
    return c.package("w5modules",[main,provider])

def arrays():
    typ={"array":3,"element":"U8"}
    ops=[c.n("values","array.make",typ,[u8(20),u8(37),u8(94)]),c.n("slot","stack.place",typ),
         c.n("copy","ref.store",c.v("slot"),c.v("values"))]
    blocks=[c.block("entry",ops,c.n("at","array.write",c.v("slot"),u32(1),u8(181),c.edge("probe"),c.edge("bad"))),
            c.block("probe",[],c.n("outside","array.write",c.v("slot"),u32(3),u8(7),c.edge("bad"),c.edge("read"))),
            c.block("read",[],c.n("lookup","array.read",c.v("slot"),u32(1),c.edge("found"),c.edge("bad"))),
            c.block("found",[],c.ret(c.bp("found","byte"),"pass"),[c.param("byte","U8")]),
            c.block("bad",[],c.ret(u8(254),"unexpected"))]
    return c.one("w5arrays",[c.fn("run",[],"U8",blocks)])

def records():
    typ=c.nom("package")
    rec=c.record("package",[c.param("stamp","U8"),c.param("word","U32"),c.param("limit","U8")])
    fields=[c.field("stamp",u8(88)),c.field("word",u32(0xDEAD3010)),c.field("limit",u8(129))]
    make=c.linear("assemble",[],typ,[c.n("value","record.make",typ,fields)],c.ret(c.v("value")))
    ops=[c.call("parcel","assemble"),c.n("head","record.field",c.v("parcel"),"stamp"),
         c.n("a","ref.load",c.v("head")),c.n("tail","record.field",c.v("parcel"),"limit"),
         c.n("b","ref.load",c.v("tail")),c.n("sum","u8.add.checked",c.v("a"),c.v("b"))]
    return c.one("w5records",[rec,make,c.fn("run",[],"U8",checked_byte(ops,"sum",["Overflow"]))])

def ownership():
    ops=[c.n("original","copy",u8(98)),c.n("transferred","move",c.v("original")),c.n("slot","stack.place","U8"),
         c.n("init","ref.store",c.v("slot"),c.v("transferred")),c.n("loan","borrow.read",c.v("slot")),
         c.n("observed","ref.load",c.v("loan")),c.n("end","borrow.end",c.v("loan"))]
    return c.one("w5ownership",[unitless_main(ops,c.v("observed"))])

def errors():
    typ={"array":2,"element":"U8"}
    # Only the exact observed error arm advances to the next marker.
    def mark(name,ch):
        return [c.n(name+"ok","result.ok","U8.Overflow",u8(ord(ch))),c.n(name+"io","port.emit034",c.v(name+"ok"))]
    blocks=[c.block("entry",[c.n("addition","u8.add.checked",u8(240),u8(16))],
                    match("overflow",c.v("addition"),("Ok","unexpectedByte"),("Overflow","sub"))),
            c.block("sub",[*mark("over","O"),c.n("subtract","u8.sub.checked",u8(19),u8(20))],
                    match("underflow",c.v("subtract"),("Ok","unexpectedByte"),("Underflow","index"))),
            c.block("index",[*mark("under","U"),c.n("pair","array.make",typ,[u8(3),u8(8)])],
                    c.n("read","array.read",c.v("pair"),u32(0xFFFFFFFF),c.edge("unexpectedByte"),c.edge("missing"))),
            c.block("missing",[c.n("reported","result.err","U32.Bounds","Bounds")],
                    match("bounds",c.v("reported"),("Ok","unexpectedWord"),("Bounds","finish"))),
            c.block("finish",mark("miss","B"),c.ret(u8(43),"complete")),
            c.block("unexpectedByte",[],c.ret(u8(211),"wrongByte"),[c.param("byte","U8")]),
            c.block("unexpectedWord",[],c.ret(u8(212),"wrongWord"),[c.param("word","U32")])]
    return c.one("w5errors",[c.fn("run",[],"U8",blocks,effects=[{"kind":"Emit","port":"stdout"}])],
                 ports=["stdout034/1"])

def memory():
    const={"id":"initial","name":"initial","kind":"static","visibility":"private","type":"U8","initial":u8(53)}
    ops=[c.n("base","static.place",{"module":"app","def":"initial"}),c.n("init","ref.load",c.v("base")),
         c.n("slot","stack.place","U8"),c.n("seed","ref.store",c.v("slot"),c.v("init")),
         c.n("old","ref.load",c.v("slot")),c.n("new","ref.store",c.v("slot"),u8(146)),
         c.n("after","ref.load",c.v("slot")),c.n("total","u8.add.checked",c.v("old"),c.v("after"))]
    return c.one("w5memory",[const,c.fn("run",[],"U8",checked_byte(ops,"total",["Overflow"]))])

def payload():
    return bytes(i%251 for i in range(4097))

def external():
    data=payload(); typ={"array":len(data),"element":"U8"}
    const={"id":"buffer","name":"buffer","kind":"static","visibility":"private","type":typ,
           "initial":{"array":ascii_bytes(data)}}
    ops=[c.n("storage","static.place",{"module":"app","def":"buffer"}),c.n("write","port.write",c.v("storage"))]
    blocks=[c.block("entry",ops,match("outcome",c.v("write"),("Ok","ok"),("ShortWrite","partial"),("WriteFailure","failed"))),
            c.block("ok",[c.n("len","u32.eq",c.bp("ok","count"),u32(len(data)))],
                    c.n("check","condbr",c.v("len"),c.edge("commit"),c.edge("sizeError")),[c.param("count","U32")]),
            c.block("commit",[c.n("marker","result.ok","U8.Overflow",u8(87)),c.n("notice","port.emit034",c.v("marker"))],
                    c.ret(u8(23),"written")),
            c.block("partial",[],c.ret(u8(24),"short")),c.block("failed",[],c.ret(u8(25),"rejected")),
            c.block("sizeError",[],c.ret(u8(26),"badCount"))]
    return c.one("w5external",[const,c.fn("run",[],"U8",blocks,effects=[{"kind":"Emit","port":"stdout"}])],
                 ports=["stdout.bytes/1","stdout034/1"])

EXAMPLES={"A-hello":hello,"B-arithmetic":arithmetic,"C-branch":branch,"D-loop":loop,
          "E-functions":functions,"F-modules":modules,"G-arrays":arrays,"H-records":records,
          "I-ownership":ownership,"J-errors":errors,"K-memory":memory,"L-external":external}

if __name__=="__main__":
    target=ROOT/"w5/examples"
    target.mkdir(parents=True,exist_ok=True)
    for name,model in EXAMPLES.items():
        (target/(name+".cj1")).write_bytes(c.cj1.encode(model()))

