"""Ten new Core0 subjects written after the implementation freeze. Only CJ1 constructors are imported."""
import random
from multiprocessing import Pool
from w1.wire import cj1
from w2.tests import programs as c
from w6.common import need,sha
from w6.evidence import publish
from w6.provenance import trust
from .freeze import check
from .runner import HERE,qualify

BASE_SEED=731811
v=c.v
u=lambda x:{"u8":x}
word=lambda x:{"u32":x}


def choose(id,predicate,yes,no):
    return c.n(id,"condbr",predicate,c.edge(yes),c.edge(no))


def split(id,res,arms):
    return c.n(id,"matchResult",res,[{"tag":tag,"edge":c.edge(target)} for tag,target in arms])


def mainfn(nodes,term,**kw):
    return c.linear("run",[],"U8",nodes,term,**kw)


def package(id,defs,rc,packets=(),ports=()):
    return c.one(id,defs,ports=ports),{"exitCode":rc,"stdoutHex":b"".join(packets).hex(),"stderrHex":"","packetsHex":[p.hex() for p in packets]}


def recipes():
    rng=random.Random(BASE_SEED)
    a,b=sorted(rng.sample(range(25,180),2))
    # Select a band in an unsigned 32-bit domain straddling bit 31.
    pivot=2**31+rng.randrange(2000)
    fn=c.fn("band",[c.param("n","U32")],"U8",[
        c.block("entry",[c.n("low","u32.lt",c.p("n"),word(pivot))],choose("first",v("low"),"left","next")),
        c.block("next",[c.n("same","u32.eq",c.p("n"),word(pivot))],choose("second",v("same"),"center","right")),
        c.block("left",[],c.ret(u(13),"lo")),c.block("center",[],c.ret(u(41),"mid")),c.block("right",[],c.ret(u(97),"hi"))])
    yield "bands",package("lateBands",[fn,mainfn([c.call("classified","band",word(pivot+1))],c.ret(v("classified")))],97)

    # Propagate overflow inside a helper and let the caller convert that error into a defined status.
    calc=c.fn("triple",[c.param("n","U8")],{"result":"U8.Overflow"},[
        c.block("entry",[c.n("product","u8.mul.checked",c.p("n"),u(3))],
                c.n("carry","result.propagate",v("product"),c.edge("value"),[{"from":"Overflow","to":"Overflow"}])),
        c.block("value",[c.n("wrapped","result.ok","U8.Overflow",c.bp("value","x"))],c.ret(v("wrapped"),"done"),[c.param("x","U8")])])
    dispatch=c.fn("run",[],"U8",[c.block("entry",[c.call("answer","triple",u(151))],
        split("test",v("answer"),[("Ok","pass"),("Overflow","limit")])),
        c.block("pass",[],c.ret(c.bp("pass","x"),"some"),[c.param("x","U8")]),c.block("limit",[],c.ret(u(27),"overflow"))])
    yield "propagation",package("latePropagate",[calc,dispatch],27)

    # Packet boundaries distinguish the output from one contiguous write.
    chunks=[bytes([a,0,b]),bytes([b,a])]
    ops=[]
    for i,chunk in enumerate(chunks):
        ops.extend([c.n("bytes"+str(i),"array.make",{"array":len(chunk),"element":"U8"},[u(x) for x in chunk]),
                    c.n("sent"+str(i),"port.write",v("bytes"+str(i)))])
    yield "packets",package("latePackets",[mainfn(ops,c.ret(u(32)),effects=[{"kind":"Emit","port":"stdout"}])],32,chunks,["stdout.bytes/1"])

    # Two independent cycles with block parameters; the second starts with the first result.
    def loop(id,threshold,step):
        return c.fn(id,[c.param("start","U8")],"U8",[
            c.block("enter",[],c.br("init","test",c.p("start"))),
            c.block("test",[c.n("again","u8.lt",c.bp("test","i"),u(threshold))],choose("fork",v("again"),"advance","end"),[c.param("i","U8")]),
            c.block("advance",[c.n("next","u8.add.checked",c.bp("test","i"),u(step))],split("choice",v("next"),[("Ok","back"),("Overflow","bad")])),
            c.block("back",[],c.br("repeat","test",c.bp("back","v")),[c.param("v","U8")]),
            c.block("end",[],c.ret(c.bp("test","i"),"found")),c.block("bad",[],c.ret(u(250),"failed"))])
    ops=[c.call("lower","lower",u(1)),c.call("upper","upper",v("lower"))]
    yield "two-cycles",package("lateTwoCycles",[loop("lower",14,4),loop("upper",32,3),mainfn(ops,c.ret(v("upper")))],32)

    # Last permitted versus first forbidden index; domain-specific fallback preserves first read.
    data=rng.sample(range(10,200),5);typ={"array":5,"element":"U8"}
    f=c.fn("run",[],"U8",[
        c.block("entry",[c.n("table","array.make",typ,[u(i) for i in data])],c.n("last","array.read",v("table"),word(4),c.edge("edge"),c.edge("bad"))),
        c.block("edge",[],c.n("absent","array.read",v("table"),word(5),c.edge("badByte"),c.edge("out")),[c.param("last","U8")]),
        c.block("out",[],c.ret(c.bp("edge","last"),"known")),c.block("bad",[],c.ret(u(1),"unexpected")),
        c.block("badByte",[],c.ret(u(2),"unexpectedByte"),[c.param("bad","U8")])])
    yield "bounds-prefix",package("lateBoundary",[f],data[-1])

    # Mixed-width record passed and returned through a function.
    nominal=c.nom("stamp")
    rec=c.record("stamp",[c.param("ticket","U32"),c.param("marker","U8")])
    echo=c.linear("roundtrip",[c.param("s",nominal)],nominal,[],c.ret(c.p("s")))
    ops=[c.n("stampValue","record.make",nominal,[c.field("ticket",word(2**32-1)),c.field("marker",u(b))]),
         c.call("reopen","roundtrip",v("stampValue")),c.n("m","record.field",v("reopen"),"marker"),c.n("actual","ref.load",v("m"))]
    yield "record-roundtrip",package("latePacketStamp",[rec,echo,mainfn(ops,c.ret(v("actual")))],b)

    # Nominal enum discriminant controls a function taking parameters from both sides of high bit.
    tags=["less","equal","greater"]
    enum={"id":"order","name":"Order","kind":"enum","visibility":"public","variants":tags}
    et=c.nom("order")
    factory=c.fn("orderOf",[c.param("left","U32"),c.param("right","U32")],et,[
        c.block("enter",[c.n("before","u32.lt",c.p("left"),c.p("right"))],choose("branch",v("before"),"less","other")),
        c.block("other",[c.n("after","u32.gt",c.p("left"),c.p("right"))],choose("classify",v("after"),"greater","equal")),
        *[c.block(k,[c.n("made"+k,"enum.make",et,k)],c.ret(v("made"+k),"ret"+k)) for k in tags]])
    classifier=c.fn("run",[],"U8",[c.block("entry",[c.call("cmp","orderOf",word(2**31),word(2**31-1))],
              c.n("readTag","enum.match",v("cmp"),[{"tag":k,"edge":c.edge(k)} for k in tags])),
              *[c.block(k,[],c.ret(u(i),"value"+k)) for i,k in enumerate(tags,101)]])
    yield "nominal-order",package("lateOrdering",[enum,factory,classifier],103)

    # Observe old and new values across a write through a regional parameter.
    helper=c.linear("exchange",[c.param("x",c.ref("write","cell")),c.param("to","U8")],"U8",[
        c.n("prev","ref.load",c.p("x")),c.n("save","ref.store",c.p("x"),c.p("to"))],c.ret(v("prev")),
        regions=["cell"],effects=[c.eff("Read","cell"),c.eff("Write","cell")])
    ops=[c.n("mem","stack.place","U8"),c.n("init","ref.store",v("mem"),u(a)),c.n("loan","borrow.write",v("mem")),
         c.call("was","exchange",v("loan"),u(b),regions=[("cell","scratch")]),c.n("release","borrow.end",v("loan")),
         c.n("now","ref.load",v("mem")),c.n("diff","u8.sub.checked",v("now"),v("was"))]
    entry=c.fn("run",[],"U8",[c.block("start",ops,split("match",v("diff"),[("Ok","ok"),("Underflow","bad")])),
         c.block("ok",[],c.ret(c.bp("ok","n"),"distance"),[c.param("n","U8")]),c.block("bad",[],c.ret(u(249),"fail"))],regions=["scratch"])
    yield "exchange",package("lateExchange",[helper,entry],b-a)

    # Module contract carries a result rather than only a scalar.
    pid="lateImportResult"
    f=c.linear("narrow",[c.param("arg","U32")],{"result":"U8.OutOfRange"},[
        c.n("encoded","u32.convert.exact",c.p("arg"))],c.ret(v("encoded")))
    lib=c.mod("encoding",[f],["narrow"])
    app=c.fn("run",[],"U8",[c.block("begin",[c.call("response","b.narrow",word(256),imported=True)],
           split("decode",v("response"),[("Ok","ok"),("OutOfRange","outside")])),
           c.block("ok",[],c.ret(c.bp("ok","n"),"fitted"),[c.param("n","U8")]),c.block("outside",[],c.ret(u(92),"tooLarge"))])
    caller=c.mod("app",[app],imports=[c.link(pid,lib,"narrow")])
    yield "import-result",(c.package(pid,[lib,caller]),{"exitCode":92})

    # Repeated read loans observe an owner write made between the loans.
    ops=[c.n("x","stack.place","U8"),c.n("first","ref.store",v("x"),u(a)),c.n("snapshot","borrow.read",v("x")),
         c.n("old","ref.load",v("snapshot")),c.n("endFirst","borrow.end",v("snapshot")),c.n("replace","ref.store",v("x"),u(b)),
         c.n("second","borrow.read",v("x")),c.n("new","ref.load",v("second")),c.n("endLast","borrow.end",v("second")),
         c.n("changed","u8.ne",v("old"),v("new"))]
    f=c.fn("run",[],"U8",[c.block("entry",ops,choose("which",v("changed"),"fresh","stale")),
                          c.block("fresh",[c.n("ascending","u8.ge",v("new"),v("old"))],choose("checkOrder",v("ascending"),"confirmed","stale")),
                          c.block("confirmed",[],c.ret(v("new"),"seen")),c.block("stale",[],c.ret(u(0),"lost"))])
    yield "fresh-reads",package("lateFreshReads",[f],b)


def compose(pkg,wanted,rng):
    """Draw and materialize a new call graph only after verifying the final freeze."""
    from copy import deepcopy
    mods=deepcopy(pkg["modules"])
    project=pkg["project"]; entry=project["entry"]
    module=next(m for m in mods if m["id"]==entry["module"])
    original=next(f for f in module["definitions"] if f["id"]==entry["def"])
    regions=original["body"]["contract"]["regions"]
    x=wanted["exitCode"];ops=[c.call("original",entry["def"],regions=[(key,key) for key in regions])]
    value=v("original"); choices=[]
    for i,kind in enumerate(rng.sample(["band","distance","uint32","heartbeat"],rng.randint(2,4))):
        name="stage"+str(i); param=c.p("input"); threshold=rng.randrange(3,251)
        parameters=[c.param("input","U8")]
        if kind=="band":
            fallback=rng.randrange(256)
            f=c.fn(name,parameters,"U8",[
                c.block("test",[c.n("ordered","u8.ge",param,u(threshold))],choose("branch",v("ordered"),"kept","changed")),
                c.block("kept",[],c.ret(param,"retained")),c.block("changed",[],c.ret(u(fallback),"replace"))])
            x=x if x>=threshold else fallback
        elif kind=="distance":
            f=c.fn(name,parameters,"U8",[
                c.block("test",[c.n("subtract","u8.sub.checked",param,u(threshold))],split("fork",v("subtract"),[("Ok","ok"),("Underflow","low")])),
                c.block("ok",[],c.ret(c.bp("ok","out"),"good"),[c.param("out","U8")]),c.block("low",[],c.ret(u(0),"floor"))])
            x=max(x-threshold,0)
        elif kind=="uint32":
            f=c.fn(name,parameters,"U8",[
                c.block("input",[c.n("wide","u8.widen",param),c.n("sum","u32.add.checked",v("wide"),word(threshold))],
                        split("result",v("sum"),[("Ok","ok"),("Overflow","bad")])),
                c.block("ok",[c.n("small","u32.le",c.bp("ok","n"),word(255))],choose("which",v("small"),"kept","bad"),[c.param("n","U32")]),
                c.block("kept",[],c.ret(param,"originalValue")),c.block("bad",[],c.ret(u(255),"clamped"))])
            x=x if x+threshold<=255 else 255
        else:
            extra=name+"unit"
            module["definitions"].append(c.linear(extra,[],"Unit",[],c.unit("settled")))
            f=c.linear(name,parameters,"U8",[c.call("sync",extra)],c.ret(param))
        module["definitions"].append(f)
        ops.append(c.call("result"+str(i),name,value));value=v("result"+str(i))
        choices.append([kind,threshold])
    effects=original["body"]["contract"]["effects"]
    module["definitions"].append(c.linear("qualification",[],"U8",ops,c.ret(value),effects=effects,regions=regions))
    pkg=c.package(project["id"],mods,entry="qualification",owner=entry["module"],ports=project["ports"])
    return pkg,dict(wanted,exitCode=x),choices


def job(args):
    name,pkg,wanted,seed,choices,base=args
    src=HERE/"heldout"/(name+".cj1");src.parent.mkdir(exist_ok=True)
    src.write_bytes(cj1.encode(pkg))
    result=qualify(src,HERE/"artifacts/heldout"/name/"program",baseline=base,expected=wanted)
    print(name,result["status"],result["diagnostics"],flush=True)
    return {"name":name,"sourceHash":sha(src.read_bytes()),"seed":seed,"composition":choices,"reference":wanted,
            **{k:result.get(k) for k in ("status","validationID","project","revision","root","artifactHash","observed","stages","diagnostics")}}


def main():
    frozen=check();baseline=trust()
    seed=int(frozen["freezeID"][-12:],16)
    items=[]
    for i,(name,(proto,wanted)) in enumerate(recipes()):
        pkg,expected,choices=compose(proto,wanted,random.Random(seed+i))
        items.append((name,pkg,expected,seed+i,choices,baseline))
    with Pool(3) as pool:rows=pool.map(job,items)
    seen={sha(p.read_bytes()) for p in (HERE/"corpus").glob("*.cj1")}
    ok=len(rows)==len({r["sourceHash"] for r in rows})==10 and all(r["status"]=="Accepted" and r["sourceHash"] not in seen for r in rows)
    need(check()==frozen,"FreezeChanged","holdouts")
    publish(HERE/"results/holdout.json",{"status":"Accepted" if ok else "Rejected","freezeID":frozen["freezeID"],
        "author":"W7 qualification, independent of W4 backend implementation","seed":BASE_SEED,"subjects":rows})
    return ok


if __name__=="__main__":raise SystemExit(0 if main() else 1)

