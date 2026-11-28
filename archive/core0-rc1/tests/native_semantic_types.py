"""W8.6 required type and CFG checks against an independently pinned W2 input."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.frontend.api import load
from w1.wire import Failure, cj1
from w2 import semantic
from w2.artifact import DEFAULT_BUDGET
from w2.tests import programs as p


def cases():
    def simple(name,params,result,ops,ret):
        return p.one(name,[p.linear("run",params,result,ops,p.ret(ret))])
    yield "scalar-function", simple("scalarCheck",[p.param("left","U8")],"U32",
          [p.n("widen","u8.widen",p.p("left"))],p.v("widen")), None
    ag = p.linear("callee",[p.param("some","U8")],"U8",[],p.ret(p.p("some")))
    bad = p.linear("run",[],"U8",[p.call("invoke","callee",{"bool":False})],p.ret(p.v("invoke")))
    yield "wrong-call-argument",p.one("wrongArgument",[ag,bad]),"TypeMismatch"
    yield "wrong-return",simple("wrongReturn",[],"Bool",[],{"u8":1}),"TypeMismatch"
    yield "nominal-identity",p.aggregates("nominal"),"TypeMismatch"
    yield "wrong-explicit-conversion",simple("wrongConversion",[],{"result":"U8.OutOfRange"},
          [p.n("narrow","u32.convert.exact",{"u8":7})],p.v("narrow")),"TypeMismatch"
    yield "nominal-layout-field-types",p.aggregates(),None
    blocks = [p.block("entry",[],p.br("start","loop")),p.block("exit",[],p.unit("done")),
              p.block("loop",[],p.n("again","condbr",p.p("repeat"),p.edge("loop"),p.edge("exit")))]
    yield "reachable-loop",p.one("flowLoop",[p.fn("run",[p.param("repeat","Bool")],"Unit",blocks)]),None
    blocks=[p.block("entry",[],p.n("choose","condbr",p.p("flag"),p.edge("left"),p.edge("right"))),
            p.block("left",[p.n("defined","copy",{"u8":1})],p.br("viaLeft","join")),
            p.block("right",[],p.br("viaRight","join")),p.block("join",[],p.ret(p.v("defined")))]
    yield "non-dominating-use",p.one("splitValue",[p.fn("run",[p.param("flag","Bool")],"U8",blocks)]),"InvalidControlFlow"
    blocks=[p.block("entry",[],p.br("send","exit",{"bool":False})),
            p.block("exit",[],p.ret(p.bp("exit","x")),[p.param("x","U8")])]
    yield "edge-type",p.one("badEdge",[p.fn("run",[],"U8",blocks)]),"TypeMismatch"


def observe(fun):
    try:
        sir=fun()
    except Failure as err:
        return {"status":"Rejected","diagnostic":err.item},None
    data=sir.export_result()
    return {"status":"Accepted","sirHash":sir.sir_hash,"bytes":len(data),
            "wireSHA256":"sha256:"+hashlib.sha256(data).hexdigest()},data


def budget_cases():
    empty=p.one("budgetCutoff",[p.linear("run",[],"Unit",[],p.unit())])
    yield "budget-below-empty-function",empty,"ResourceLimit",1
    yield "budget-one-below-empty-function",empty,"ResourceLimit",2
    yield "budget-exact-empty-function",empty,None,3
    first=p.linear("first",[],"Unit",[],p.unit())
    second=p.fn("run",[],"U8",[p.block("entry",[p.n("x","copy",{"u8":2})],p.br("go","exit")),
                                p.block("exit",[],p.ret(p.v("x")))])
    yield "budget-cumulative-program-points",p.one("cumulativeLimit",[first,second]),"ResourceLimit",8


def run(bootstrap, component=None):
    if not bootstrap:
        from native.semantic.api import compile_result
    rows=[]
    stats={}
    controls=[(name,pkt,expected,DEFAULT_BUDGET) for name,pkt,expected in cases()]
    controls.extend(budget_cases())
    with tempfile.TemporaryDirectory(prefix="aura-w86-types-") as tmp:
        for name,pkt,expected,budget in controls:
            src=Path(tmp)/(name+".cj1")
            src.write_bytes(cj1.encode(pkt))
            front=load(src,mode="native",revision=pkt["revisionID"])
            src.unlink()
            oracle,b1=observe(lambda:semantic.compile_result(front,budget=budget))
            def code(obs):
                return obs.get("diagnostic",{}).get("code")
            row={"case":name,"expectedCode":expected,"revision":pkt["revisionID"],"bootstrap":oracle}
            if budget!=DEFAULT_BUDGET: row["budget"]=budget
            good=code(oracle)==expected
            if not bootstrap:
                with patch.object(semantic,"_candidate",side_effect=AssertionError("Native called Bootstrap semantic analyser")):
                    actual,b2=observe(lambda:compile_result(front,mode="native",implementation_dir=component,stats=stats,budget=budget))
                row["native"]=actual
                good=good and actual["status"]==oracle["status"] and code(actual)==expected and b1==b2
                if expected is not None:
                    good=good and actual["diagnostic"]==oracle["diagnostic"]
            row["status"]="Accepted" if good else "Rejected"
            rows.append(row)
    report={"scope":"Bootstrap control" if bootstrap else "Native Semantic Core type and flow checks",
            "status":"Accepted" if all(r["status"]=="Accepted" for r in rows) else "Rejected","cases":rows}
    if not bootstrap:
        report["nativeImage"]=stats["image"]
    return report


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bootstrap-only",action="store_true")
    ap.add_argument("--component",type=Path,help="directory containing the locally built semantic component")
    ap.add_argument("--output",required=True,type=Path)
    args=ap.parse_args()
    results=run(args.bootstrap_only,args.component)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(results,indent=2,ensure_ascii=False)+"\n",encoding="utf8")
    print(results["status"],[(r["case"],r["status"]) for r in results["cases"]],flush=True)
    sys.exit(results["status"]!="Accepted")
