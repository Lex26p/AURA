"""Executable workloads and deliberately bounded resource measurements for the RC profile."""
from pathlib import Path
import sys
import tempfile
from w1.wire import cj1
from w2.tests import programs as c
from w4.tests.programs import pressure
from w6.common import Issue,need,parse
from w6.evidence import publish
from w6.provenance import trust
from .runner import HERE,LIMITS,admission,qualify,limit
from .cli import bounded


def depth(modules=16):
    pid="rcModuleDepth"
    base=c.mod("lib0",[c.linear("value",[],"U8",[],c.ret({"u8":149}))],["value"])
    mods=[base]
    for i in range(1,modules):
        ops=[c.call("use","b.value",imported=True)]
        f=c.linear("value",[],"U8",ops,c.ret(c.v("use")))
        mods.append(c.mod("lib"+str(i),[f],["value"],[c.link(pid,mods[-1],"value")]))
    return c.package(pid,mods,owner=mods[-1]["id"],entry="value")


def live(count=18):
    pkg=pressure(count)
    defs=pkg["modules"][0]["definitions"]
    op=c.call("packed","run",*[{"u8":66+i} for i in range(count)])
    body=[c.block("entry",[op],c.n("index","array.read",c.v("packed"),{"u32":count},c.edge("ok"),c.edge("bad"))),
          c.block("ok",[c.n("verify","u32.eq",c.bp("ok","answer"),{"u32":66})],
                  c.n("choose","condbr",c.v("verify"),c.edge("pass"),c.edge("bad")),[c.param("answer","U32")]),
          c.block("pass",[],c.ret({"u8":66},"right")),c.block("bad",[],c.ret({"u8":0},"wrong"))]
    return c.package("rcPressure",[c.mod("app",[*defs,c.fn("main",[],"U8",body)])],entry="main")


def stores(n=52):
    ops=[c.n("region","stack.place","U8"),c.n("seed","ref.store",c.v("region"),{"u8":0})]
    for i in range(n):
        ops.extend([c.n("read"+str(i),"ref.load",c.v("region")),c.n("write"+str(i),"ref.store",c.v("region"),{"u8":i+1})])
    ops.append(c.n("observed","ref.load",c.v("region")))
    return c.one("rcWrites",[c.linear("run",[],"U8",ops,c.ret(c.v("observed")))])


def stack(name,n,size):
    fs=[]
    for i in range(n):
        nodes=[c.n("bytes","stack.place",{"array":size,"element":"U8"})]
        if i:nodes.append(c.call("down","f"+str(i-1)))
        fs.append(c.linear("f"+str(i),[],"U8",nodes,c.ret(c.v("down") if i else {"u8":21})))
    return c.package(name,[c.mod("app",fs)],entry="f"+str(n-1))


def run():
    baseline=trust()
    rows=[]
    for name,pkg,expected in (("cfg",c.growth(12),11),("depth",depth(),149),("pressure",live(),66),
                              ("writes",stores(),52),("array",stack("rcArray",1,16384),21),
                              ("frameTooLarge",stack("rcFrame",1,LIMITS["frameBytes"]+1),"LayoutLimit"),
                              ("pathTooLarge",stack("rcStackPath",12,750000),"LayoutLimit")):
        dest=HERE/"artifacts/stability"/name
        dest.mkdir(parents=True,exist_ok=True)
        src=dest/"source.cj1";src.write_bytes(cj1.encode(pkg))
        r=qualify(src,dest/"program",expected=expected if isinstance(expected,int) else None,baseline=baseline)
        ok=(r["status"]=="Accepted" if isinstance(expected,int) else
            r["status"] in ("Rejected","Unknown") and r["diagnostics"][0]["code"]==expected)
        rows.append(dict(case=name,expected=expected,passed=ok,**{k:r.get(k) for k in ("status","counts","diagnostics","validationID","buildID","elapsedMs")}))
        print(rows[-1],flush=True)
    guards=[]
    for key in ("modules","blocks","functions","operations"):
        block={"operations":[]}
        fn={"kind":"function","body":{"blocks":[block]}}
        mod={"definitions":[fn]}
        pkg={"modules":[mod]}
        target={"modules":(pkg,"modules",mod),"functions":(mod,"definitions",fn),"blocks":(fn["body"],"blocks",block),
                "operations":(block,"operations",{})}[key]
        target[0][target[1]]=[target[2]]*(LIMITS[key] + (0 if key=="operations" else 1))
        try:admission([pkg])
        except Issue as e:
            need(e.status=="Unknown" and e.detail["resource"]==key,"BudgetGuard",key)
            guards.append({"case":key,"status":e.status,"detail":e.detail})
        else:raise AssertionError(key)
    with tempfile.TemporaryDirectory() as td:
        temp=Path(td)
        over=temp/"large.cj1"
        with over.open("wb") as fd:fd.truncate(LIMITS["sourceBytes"]+1)
        r=qualify(over,temp/"out")
        need(r["status"]=="Unknown" and not (temp/"out").exists(),"SourceBudget",r)
        guards.append(dict(case="sourceBytes",status=r["status"],detail=r["diagnostics"]))
        from w6.common import Snapshot
        binary=temp/"size-test"
        with binary.open("wb") as fd:fd.truncate(LIMITS["elfBytes"]+1)
        try:Snapshot().read(binary)
        except Issue as e:
            need(e.status=="Unknown" and e.code=="ResourceLimit","BinaryBudget",e.detail)
            guards.append(dict(case="elfBytes",status=e.status,observed=binary.stat().st_size))
        else:raise AssertionError("ELF size")
    try:bounded([sys.executable,"-c","import time;time.sleep(8)"],timeout=1)
    except Issue as e:
        need(e.status=="Unknown","WallClock",e.status)
        guards.append(dict(case="wall-time",status=e.status,detail=e.detail))
    else:raise AssertionError("wall time")
    code="import sys\ntry: a=bytearray(128<<20)\nexcept MemoryError: sys.exit(42)\nsys.exit(0)"
    rc,_=bounded([sys.executable,"-c",code],memory=64<<20)
    need(rc==42,"AddressSpace",rc)
    guards.append(dict(case="address-space",requestedBytes=128<<20,trialLimitBytes=64<<20,exitAfterMemoryError=rc))
    result={"status":"Accepted" if all(r["passed"] for r in rows) else "Rejected","workloads":rows,"boundaries":guards,"limits":LIMITS}
    publish(HERE/"results/stability.json",result)
    return result


if __name__=="__main__":
    raise SystemExit(0 if run()["status"]=="Accepted" else 1)

