"""Fresh Core0 programs assembled with the canonical W0 publisher and W2 input constructors."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from w2.tests import programs as c


def diamond():
    branches = [c.block("begin", [], c.n("select", "condbr", c.p("choice"), c.edge("ice"), c.edge("fire")))]
    for name, value in (("ice", 71), ("fire", 93)):
        branches.append(c.block(name, [c.n("take"+name, "copy", {"u8": value})],
                                c.br("out"+name, "blend", c.v("take"+name))))
    branches.append(c.block("blend", [c.n("wide", "u8.widen", c.bp("blend", "picked"))],
                            c.ret(c.v("wide")), [c.param("picked", "U8")]))
    return c.one("branchChoice", [c.fn("run", [c.param("choice", "Bool")], "U32", branches)])


def counter():
    val = c.bp("test", "current")
    blocks = [c.block("start", [], c.br("initial", "test", {"u8": 0})),
              c.block("test", [c.n("enough", "u8.ge", val, c.p("limit"))],
                      c.n("testLimit", "condbr", c.v("enough"), c.edge("done"), c.edge("advance")),
                      [c.param("current", "U8")]),
              c.block("advance", [c.n("increment", "u8.add.checked", val, {"u8": 1})],
                      c.n("switch", "matchResult", c.v("increment"),
                          [{"tag":"Ok", "edge":c.edge("next")}, {"tag":"Overflow", "edge":c.edge("stopEarly")}])),
              c.block("next", [], c.br("back", "test", c.bp("next", "updated")), [c.param("updated", "U8")]),
              c.block("done", [], c.ret(val, "exact")), c.block("stopEarly", [], c.ret({"u8": 255}, "cap"))]
    return c.one("countToBound", [c.fn("run", [c.param("limit","U8")], "U8", blocks)])


def exits():
    blocks = [c.block("begin", [], c.n("test", "condbr", c.p("flag"), c.edge("small"), c.edge("large"))),
              c.block("small", [], c.ret({"u32":10}, "low")), c.block("large", [], c.ret({"u32":901}, "high")),
              c.block("orphan", [c.n("unused", "u32.eq", {"u32":17}, {"u32":23})],
                      c.ret({"u32":77}, "unseen"))]
    return c.one("separateExits", [c.fn("run", [c.param("flag","Bool")], "U32", blocks)])


def parallel_values():
    ops = [c.n("north","u8.widen",c.p("a")), c.n("south","u8.widen",c.p("b")),
           c.n("compare","u32.lt",c.v("north"),c.v("south"))]
    return c.one("independentValues", [c.linear("run", [c.param("a","U8"),c.param("b","U8")], "Bool",
                                               ops, c.ret(c.v("compare")))])


def history():
    dest = c.p("meter")
    ops = [c.n("first","ref.load",dest),c.n("again","ref.load",dest),
           c.n("change","ref.store",dest,c.p("replacement")),c.n("latest","ref.load",dest),
           c.n("same","u8.eq",c.v("first"),c.v("latest"))]
    return c.one("readingHistory", [c.linear("run", [c.param("meter",c.ref("write","outside")),
                                                     c.param("replacement","U8")], "Bool",ops,c.ret(c.v("same")),
                                             regions=["outside"],effects=[c.eff("Read","outside"),c.eff("Write","outside")])])


def array_choice():
    typ = {"array":3,"element":"U8"}
    ops = [c.n("trio","array.make",typ,[{"u8":8},{"u8":13},{"u8":21}]),
           c.n("store","stack.place",typ),c.n("initial","ref.store",c.v("store"),c.v("trio"))]
    blocks = [c.block("begin",ops,c.n("alter","array.write",c.v("store"),c.p("offset"),{"u8":34},
                                      c.edge("sample"),c.edge("default"))),
              c.block("sample",[],c.n("read","array.read",c.v("store"),c.p("offset"),c.edge("value"),c.edge("default"))),
              c.block("value",[],c.ret(c.bp("value","picked"),"found"),[c.param("picked","U8")]),
              c.block("default",[],c.ret({"u8":55},"missing"))]
    return c.one("arrayChoice",[c.fn("run",[c.param("offset","U32")],"U8",blocks)])


def record_reader():
    rec = c.record("window",[c.param("lower","U8"),c.param("upper","U8")])
    ops = [c.n("pair","stack.place",c.nom("window")),c.n("lo","record.field",c.v("pair"),"lower"),
           c.n("hi","record.field",c.v("pair"),"upper"),c.n("setHi","ref.store",c.v("hi"),{"u8":29}),
           c.n("setLo","ref.store",c.v("lo"),{"u8":11}),c.n("view","borrow.read",c.v("lo")),
           c.n("copyLo","ref.load",c.v("view")),c.n("close","borrow.end",c.v("view")),
           c.n("transfer","move",c.v("copyLo"))]
    return c.one("recordWindow",[rec,c.linear("run",[],"U8",ops,c.ret(c.v("transfer")))])


def transmit():
    import_module = c.mod("normalizer",[c.linear("widen",[c.param("sample","U8")],"U32",[
        c.n("extended","u8.widen",c.p("sample"))],c.ret(c.v("extended")))],["widen"])
    uses = [c.call("small","b.widen",c.p("x"),imported=True),
            c.call("other","b.widen",{"u8":127},imported=True),
            c.n("over","u32.gt",c.v("small"),c.v("other"))]
    main = c.mod("app", [c.linear("run",[c.param("x","U8")],"Bool",uses,c.ret(c.v("over")))],
                 imports=[c.link("samplePipeline",import_module,"widen")])
    return c.package("samplePipeline",[main,import_module])


def notifications():
    make = lambda name, x: c.n(name,"array.make",{"array":2,"element":"U8"},[{"u8":x},{"u8":10}])
    ops = [make("A",65),make("B",66),c.n("publishA","port.write",c.v("A")),
           c.n("publishB","port.write",c.v("B"))]
    return c.one("notifications",[c.linear("run",[],"U8",ops,c.ret({"u8":5}),effects=[{"kind":"Emit","port":"stdout"}])],
                 ports=["stdout.bytes/1"])


def competing_errors():
    wide = {"result":"U8.Overflow.Underflow"}
    ops = [c.n("timesThree","u8.mul.checked",c.p("n"),{"u8":3})]
    go = lambda key, v, target, code: c.n(key,"result.propagate",c.v(v),c.edge(target),[{"from":code,"to":code}])
    blocks = [c.block("begin",ops,go("testMul","timesThree","decrease","Overflow")),
              c.block("decrease",[c.n("minusTen","u8.sub.checked",c.bp("decrease","product"),{"u8":10})],
                      go("testSub","minusTen","ok","Underflow"),[c.param("product","U8")]),
              c.block("ok",[c.n("tag","result.ok",wide["result"],c.bp("ok","answer"))],
                      c.ret(c.v("tag")),[c.param("answer","U8")])]
    return c.one("errorsInOrder",[c.fn("run",[c.param("n","U8")],wide,blocks)])


def parallel_edges():
    dest = lambda num:c.edge("selected",{"u8":num})
    blocks = [c.block("start",[],c.n("fork","condbr",c.p("flag"),dest(13),dest(7))),
              c.block("selected",[],c.ret(c.bp("selected","number")),[c.param("number","U8")])]
    return c.one("parallelEdges",[c.fn("run",[c.param("flag","Bool")],"U8",blocks)])


def loop_memory():
    cell = c.p("meter")
    blocks = [c.block("entry",[],c.br("seed","test",c.p("repeat"))),
              c.block("test",[c.n("sample","ref.load",cell)],
                      c.n("choose","condbr",c.bp("test","pending"),c.edge("write"),c.edge("exit")),
                      [c.param("pending","Bool")]),
              c.block("write",[c.n("replace","ref.store",cell,{"u8":61})],
                      c.br("back","test",{"bool":False})),
              c.block("exit",[],c.ret(c.v("sample")))]
    params = [c.param("meter",c.ref("write","loopRegion")),c.param("repeat","Bool")]
    return c.one("observedLoop",[c.fn("run",params,"U8",blocks,regions=["loopRegion"],
                                     effects=[c.eff("Read","loopRegion"),c.eff("Write","loopRegion")])])


def held_out(seed=37):
    """Shape and IDs supplied exclusively by acceptance; production modules never import this."""
    branches = (("alpha",seed),("beta",seed+1),("gamma",seed+2))
    nom = c.nom("choice")
    enum = {"id":"choice","kind":"enum","name":"Choice","variants":[k for k,_ in branches],"visibility":"public"}
    blocks = [c.block("dispatch",[],c.n("switch","enum.match",c.p("kind"),
                      [{"tag":k,"edge":c.edge(k)} for k,_ in branches]))]
    for name,n in branches:
        blocks.append(c.block(name,[c.n("pick"+name,"copy",{"u8":n})],c.br("out"+name,"commit",c.v("pick"+name))))
    blocks.append(c.block("commit", [c.n("widen","u8.widen",c.bp("commit","byte"))],
                          c.ret(c.v("widen")), [c.param("byte","U8")]))
    return c.one("heldOut"+str(seed),[enum,c.fn("run",[c.param("kind",nom)],"U32",blocks)])


EXAMPLES = {"diamond":diamond,"counter":counter,"exits":exits,"independent":parallel_values,"history":history,
            "array":array_choice,"record":record_reader,"imports":transmit,"notifications":notifications,
            "errors":competing_errors,"loop-memory":loop_memory,"parallel-edges":parallel_edges,"held-out":held_out}


if __name__=="__main__":
    folder = ROOT/"w3/examples"
    folder.mkdir(parents=True,exist_ok=True)
    for name,make in EXAMPLES.items():
        (folder/(name+".cj1")).write_bytes(c.cj1.encode(make()))
