"""Detached SIR validation controls. All modified public artifacts receive a new domain digest."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from w1.wire import cj1
from w2.artifact import sir_hash


def cases(original):
    def replace(path, change):
        value = deepcopy(original)
        obj = value
        for member in path[:-1]:
            obj = obj[member]
        obj[path[-1]] = change(obj[path[-1]])
        value["sirHash"] = sir_hash(value)
        return value

    fn = ["functions",0]
    node = [*fn,"blocks",0,"operations",0]
    yield "unaltered", original, None
    yield "forged-root", replace(["root"],lambda _:"sha256:"+"0"*64), "SnapshotMismatch"
    yield "false-operation-origin", replace([*node,"origin","node"],lambda _:"different"), "InvalidOrigin"
    yield "wrong-result-type", replace([*node,"type"],lambda _:"Bool"), "InvalidSIR"
    yield "lost-function-effect", replace([*fn,"effects","total"],lambda _:[{"kind":"Read","region":"ghost"}]), "InvalidSIR"
    yield "unlinked-memory-point", replace([*node,"memory","before"],lambda _:[]), "InvalidSIR"
    yield "changed-operand", replace([*node,"args"],lambda _:[]), "InvalidSIR"
    yield "additional-closed-field", replace(fn,lambda f:dict(f,unclaimed=True)), "InvalidSIR"
    yield "wrong-domain-hash", dict(original,sirHash="sha256:"+"0"*64), "InvalidSIR"


def run(check, original):
    """check takes detached canonical bytes and a separately captured immutable W1 result in its closure."""
    from w1.wire import Failure
    rows = []
    for name, artifact, expected in cases(original):
        raw = cj1.wire(artifact)
        try:
            verdict = check(raw)
        except Failure as exc:
            verdict = exc.report()
        code = verdict.get("diagnostic",{}).get("code")
        passed = code == expected and verdict["status"] == ("Rejected" if expected else "Accepted")
        rows.append({"case":name,"submitted":cj1.sha(raw),"resealed":artifact["sirHash"]==sir_hash(artifact),
                     "expected":expected,"validation":verdict,"status":"Accepted" if passed else "Rejected"})
    return {"status":"Accepted" if all(r["status"]=="Accepted" for r in rows) else "Rejected","cases":rows}


def examples():
    from w2.tests import programs as p
    scalar = p.one("sirScalar",[p.linear("run",[],"U8",[],p.ret({"u8":37}))])
    yield "straight-line", cj1.encode(scalar)
    yield "branch-with-initialization", cj1.encode(p.branch())
    loop = p.fn("run",[p.param("again","Bool")],"Unit",[
        p.block("entry",[],p.br("start","test")),
        p.block("test",[],p.n("branch","condbr",p.p("again"),p.edge("test"),p.edge("exit"))),
        p.block("exit",[],p.unit())])
    yield "reachable-loop", cj1.encode(p.one("sirLoop",[loop]))
    fx = p.linear("run",[p.param("arg",p.ref("read","input"))],{"result":"U8.Overflow"},[
        p.n("read","ref.load",p.p("arg")),p.n("increment","u8.add.checked",p.v("read"),{"u8":1})],
        p.ret(p.v("increment")),regions=["input"],effects=[p.eff("Read","input")])
    yield "checked-error-and-read", cj1.encode(p.one("sirChecked",[fx]))
    yield "F-modules", (ROOT/"w5/examples/F-modules.cj1").read_bytes()


def suite(directory):
    from native.frontend.api import load
    from native.semantic.api import compile_result, validate
    from w1.wire import Failure
    from w2.semantic import compile_result as bootstrap
    tested = []
    stats = {}
    mutations = {"status":"Unknown","cases":[]}
    with TemporaryDirectory(prefix="aura-sir-") as temp:
        for name,raw in examples():
            path=Path(temp)/(name+".cj1")
            path.write_bytes(raw)
            front=load(path,mode="native")
            sealed=bootstrap(front)
            row={"case":name,"revision":front.revision,"root":front.root,"oracle":sealed.sir_hash}
            try:
                with ExitStack() as disabled:
                    for target in ("w2.semantic._candidate","w2.typing_core.Types.__init__",
                                   "w2.memory.analyze","w2.validator.validate_sir"):
                        disabled.enter_context(patch(target,side_effect=AssertionError(target+" used by native route")))
                    result=compile_result(front,mode="native",implementation_dir=directory,stats=stats)
                    if name=="F-modules":
                        mutations=run(lambda data:validate(front,data,implementation_dir=directory),result.model())
                passed=result.export_result()==sealed.export_result()
                row.update(status="Accepted" if passed else "Rejected",actual=result.sir_hash,byteEqual=passed,
                           bytes=len(result.export_result()),bootstrapSemanticDisabled=True)
            except Failure as e:
                row.update(status="Rejected",diagnostic=e.item)
            tested.append(row)
    ok=all(r["status"]=="Accepted" for r in tested) and mutations["status"]=="Accepted"
    return {"status":"Accepted" if ok else "Rejected","image":stats.get("image"),
            "construction":tested,"mutations":mutations}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--implementation",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    verdict=suite(args.implementation)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(verdict,indent=2)+"\n",encoding="utf-8")
    print(verdict["status"],[(r["case"],r["status"]) for r in verdict["construction"]],flush=True)
    sys.exit(verdict["status"]!="Accepted")
