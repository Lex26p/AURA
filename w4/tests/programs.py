"""Canonical W4 inputs. AURA backend receives only the resulting accepted OIR."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from w2.tests import programs as c


def params(n, typ):
    return [c.param("a"+str(i),typ) for i in range(n)]


def pressure(count=11):
    args = params(count, "U8")
    choose = c.linear("pass", [c.param("x","U32")], "U32", [], c.ret(c.p("x")))
    wide = [c.n("wide"+str(i), "u8.widen", c.p(a["id"])) for i,a in enumerate(args)]
    values = [c.v(n["id"]) for n in wide]
    data = {"array":count+1,"element":"U32"}
    body = [*wide, c.call("late","pass",values[0]), c.n("pack","array.make",data,[*values,c.v("late")])]
    return c.one("liveAcrossCall"+str(count), [choose,c.linear("run",args,data,body,c.ret(c.v("pack")))])


def arguments():
    defs = []
    for n in (1,6,9):
        args = params(n,"U32")
        defs.append(c.linear("arg"+str(n),args,"U32",[],c.ret(c.p(args[-1]["id"]))))
    args = params(9,"U32")
    helper = c.call("permute","arg9",*[c.p(args[x]["id"]) for x in (8,0,7,1,6,2,5,3,4)])
    defs.append(c.linear("run",args,"U32",[helper],c.ret(c.v("permute"))))
    return c.one("registerAndStack",defs)


def swap():
    old = lambda x:c.bp("loop",x)
    enter = c.br("seed","loop",c.p("left"),c.p("right"),c.p("once"))
    route = c.n("route","condbr",old("again"),c.edge("step"),c.edge("end"))
    blocks = [c.block("entry",[],enter),
              c.block("loop",[],route,[c.param("x","U32"),c.param("y","U32"),c.param("again","Bool")]),
              c.block("step",[],c.br("back","loop",old("y"),old("x"),{"bool":False})),
              c.block("end",[],c.ret(old("x")))]
    return c.one("swapAtBackedge",[c.fn("run",[c.param("left","U32"),c.param("right","U32"),c.param("once","Bool")],"U32",blocks)])


def records():
    typ = c.nom("parcel")
    members=[c.param("prefix","U8"),c.param("mass","U32"),c.param("suffix","U8")]
    typedef=c.record("parcel",members)
    make=c.n("assembled","record.make",typ,[c.field(k["id"],c.p(k["id"])) for k in members])
    maker=c.linear("make",members,typ,[make],c.ret(c.v("assembled")))
    extract=c.linear("mass",[c.param("boxed",typ)],"U32",[
        c.n("place","record.field",c.p("boxed"),"mass"),c.n("load","ref.load",c.v("place"))],c.ret(c.v("load")))
    ops=[c.call("parcel","make",{"u8":35},c.p("weight"),{"u8":29}),c.call("extracted","mass",c.v("parcel"))]
    return c.one("packedReturn",[typedef,maker,extract,c.linear("run",[c.param("weight","U32")],"U32",ops,c.ret(c.v("extracted")))])


def indexed():
    arr={"array":4,"element":"U32"}
    ref=c.p("table")
    args=[c.param("table",c.ref("write","inventory",arr)),c.param("idx","U32"),c.param("replacement","U32")]
    write=c.n("write","array.write",ref,c.p("idx"),c.p("replacement"),c.edge("fetch"),c.edge("absent"))
    read=c.n("read","array.read",ref,c.p("idx"),c.edge("found"),c.edge("absent"))
    blocks=[c.block("entry",[],write),c.block("fetch",[],read),
            c.block("found",[],c.ret(c.bp("found","value"),"commit"),[c.param("value","U32")]),
            c.block("absent",[],c.ret({"u32":4294967295},"miss"))]
    return c.one("externalU32Table",[c.fn("run",args,"U32",blocks,regions=["inventory"],
                 effects=[c.eff("Read","inventory"),c.eff("Write","inventory")])])


def history():
    slot=c.p("meter")
    ops=[c.n("before","ref.load",slot),c.n("write","ref.store",slot,c.p("next")),
         c.n("after","ref.load",slot),c.n("compare","u32.lt",c.v("before"),c.v("after"))]
    fn=c.linear("run",[c.param("meter",c.ref("write","r","U32")),c.param("next","U32")],"Bool",ops,
                c.ret(c.v("compare")),regions=["r"],effects=[c.eff("Read","r"),c.eff("Write","r")])
    return c.one("observeMutation",[fn])


def borrowed():
    arg=c.param("piece",c.ref("read","s","U32"))
    reader=c.linear("observe",[arg],"U32",[c.n("x","ref.load",c.p("piece"))],c.ret(c.v("x")),
                    regions=["s"],effects=[c.eff("Read","s")])
    ops=[c.n("slot","stack.place","U32"),c.n("fill","ref.store",c.v("slot"),c.p("input")),
         c.n("handle","borrow.read",c.v("slot")),c.call("pass","observe",c.v("handle"),regions=[("s","privateStorage")]),
         c.n("end","borrow.end",c.v("handle")),c.n("sent","move",c.v("pass"))]
    return c.one("scopedPointer",[reader,c.linear("run",[c.param("input","U32")],"U32",ops,c.ret(c.v("sent")),
                                                      regions=["privateStorage"])])


def imported():
    provider=c.mod("limits",[c.linear("fits",[c.param("n","U32")],"Bool",[
        c.n("bound","u32.le",c.p("n"),{"u32":2147483657})],c.ret(c.v("bound"))) ],["fits"])
    checks=[c.call("hit","b.fits",c.p("n"),imported=True)]
    branch=c.n("pick","condbr",c.v("hit"),c.edge("yes"),c.edge("no"))
    blocks=[c.block("entry",checks,branch),c.block("yes",[],c.ret({"u8":178},"a")),c.block("no",[],c.ret({"u8":247},"b"))]
    consumer=c.mod("app",[c.fn("run",[c.param("n","U32")],"U8",blocks)],imports=[c.link("classifier",provider,"fits")])
    return c.package("classifier",[provider,consumer])


def arithmetic():
    out="U8.Overflow.Underflow"
    blocks=[c.block("start",[c.n("scale","u8.mul.checked",c.p("value"),{"u8":5})],
                    c.n("m","result.propagate",c.v("scale"),c.edge("offset"),[{"from":"Overflow","to":"Overflow"}])),
            c.block("offset",[c.n("minus","u8.sub.checked",c.bp("offset","scaled"),{"u8":3})],
                    c.n("s","result.propagate",c.v("minus"),c.edge("done"),[{"from":"Underflow","to":"Underflow"}]),
                    [c.param("scaled","U8")]),
            c.block("done",[c.n("packed","result.ok",out,c.bp("done","usable"))],c.ret(c.v("packed")),
                    [c.param("usable","U8")])]
    return c.one("checkedRecipe",[c.fn("run",[c.param("value","U8")],{"result":out},blocks)])


def port():
    t={"array":8192,"element":"U8"}
    cmd=c.linear("run",[c.param("source",c.ref("read","buffer",t))],{"result":"U32.ShortWrite.WriteFailure"},
                 [c.n("send","port.write",c.p("source"))],c.ret(c.v("send")),
                 regions=["buffer"],effects=[c.eff("Read","buffer"),{"kind":"Emit","port":"stdout"}])
    return c.one("oneRealWrite",[cmd],ports=["stdout.bytes/1"])


def notify():
    writes=[]
    for i,byte in enumerate([87,52]):
        value=c.n("v"+str(i),"result.ok","U8.Overflow",{"u8":byte})
        writes += [value,c.n("emit"+str(i),"port.emit034",c.v(value["id"]))]
    fn=c.linear("run",[],"U8",writes,c.ret({"u8":39}),effects=[{"kind":"Emit","port":"stdout"}])
    return c.one("separateNotifications",[fn],ports=["stdout034/1"])


def enum():
    typ=c.nom("colour")
    enumdef={"id":"colour","kind":"enum","name":"colour","variants":["copper","silver","gold"],"visibility":"public"}
    arms=[{"tag":k,"edge":c.edge("join",{"u32":v})} for k,v in (("copper",0x80000000),("silver",17),("gold",0xFFFFFFFF))]
    pick=c.fn("run",[c.param("item",typ)],"U32",[c.block("entry",[],c.n("match","enum.match",c.p("item"),arms)),
              c.block("join",[],c.ret(c.bp("join","code")),[c.param("code","U32")])])
    return c.one("enumWord",[enumdef,pick])


EXAMPLES={"pressure":pressure,"arguments":arguments,"swap":swap,"records":records,"indexed":indexed,"history":history,
          "borrowed":borrowed,"imported":imported,"arithmetic":arithmetic,"port":port,"notify":notify,"enum":enum}

if __name__=="__main__":
    output=ROOT/"w4/examples"
    output.mkdir(parents=True,exist_ok=True)
    for name,factory in EXAMPLES.items():
        (output/(name+".cj1")).write_bytes(c.cj1.encode(factory()))
