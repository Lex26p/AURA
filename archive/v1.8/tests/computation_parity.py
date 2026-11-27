"""Compare public observables for the same pure program on original V1.7 and V1.8."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def var(name):
    return ["var",name]


def lit(n):
    return ["lit","Int",n]


def get(expr, key):
    return ["get",expr,key]


def application(format_id):
    state, data = var("state"), var("input")
    positive = ["filter",get(data,"numbers"),"n",["lt",lit(0),var("n")]]
    scaled = ["map",positive,"n",["mul",var("n"),get(data,"factor")]]
    total = ["fold",scaled,"n","sum",lit(0),["add",var("sum"),var("n")]]
    amount = ["call","total",data]
    updated = ["put",get(state,"sums"),get(data,"id"),amount]
    count = ["add",get(state,"count"),lit(1)]
    events = {
        "save": {"input":"Batch","result":"Int","out":amount,
                 "next":["with",["with",state,"sums",updated],"count",count]},
        "read": {"input":"Text","result":"Int","out":["lookup",get(state,"sums"),data],"next":state},
        "walk": {"input":"Int","result":"Int","next":state,
                 "out":["iterate","index",lit(0),lit(4),["lt",var("index"),data],["add",var("index"),lit(1)]]},
        "divide": {"input":"Int","result":"Int","next":state,
                   "out":["recover",["quot",lit(-11),data],"divide-by-zero",lit(99)]}}
    return {"format":format_id,"stateType":"Ledger","types":{
                "Batch":{"id":"Text","numbers":"List:Int","factor":"Int"},
                "Ledger":{"count":"Int","sums":"Map:Int"}},
            "initial":{"count":0,"sums":{}},"events":events,
            "functions":{"total":{"params":[["input","Batch"]],"returns":"Int","body":total}},
            "contract":{"properties":[{"kind":"preserves","event":"walk","field":"sums"}],
                        "cases":[{"name":"bounds","steps":[{"event":"walk","input":4,"expect":4},
                                {"event":"walk","input":5,"error":"iteration-limit"}]}]}}


def observations(binary, root, version):
    root.mkdir()
    project = root/"project"
    env = {k:v for k,v in os.environ.items() if k not in ("AURA_CRASH","AURA_EFFECT_CRASH")}
    def run(*args):
        p = subprocess.run([binary,project,*args],capture_output=True,encoding="utf-8",timeout=30,env=env)
        if p.returncode:
            raise AssertionError(f"{version} {args}: {p.stdout}{p.stderr}")
        return p.stdout.strip()
    path = root/"model.json"
    path.write_text(json.dumps(application(version)),encoding="utf-8")
    verdict = run("verify",path)
    if "PROVED preserves" not in verdict or "SCENARIOS=PASS" not in verdict:
        raise AssertionError(verdict)
    run("init",path)
    run("start","pure","R1")
    traces = [
        ("save",{"id":"one","numbers":[-2,0,3,4],"factor":2},"status=ok output=14 "),
        ("read","one","status=ok output=14 "),
        ("save",{"id":"two","numbers":[],"factor":-9},"status=ok output=0 "),
        ("walk",4,"status=ok output=4 "),
        ("walk",5,"status=error error=iteration-limit "),
        ("divide",2,"status=ok output=-5 "),
        ("divide",0,"status=ok output=99 "),
        ("save",{"id":"one","numbers":[2**62],"factor":4},"status=error error=overflow "),
        ("read","missing","status=error error=missing-key "),
        ("read","one","status=ok output=14 "),
    ]
    observed = [verdict]
    for pos,(event,value,marker) in enumerate(traces,1):
        path.write_text(json.dumps(value),encoding="utf-8")
        row = run("step","pure",str(pos),event,path)
        if marker not in row:
            raise AssertionError(row)
        observed.extend([row,run("state","pure")])
    if json.loads(observed[-1]) != {"count":2,"sums":{"one":14,"two":0}}:
        raise AssertionError("failed steps changed state")
    observed.append(run("replay","pure"))
    return observed


if __name__ == "__main__":
    if len(sys.argv)!=3:
        sys.exit("Usage: computation_parity.py V17_BINARY V18_BINARY")
    binaries = [Path(arg).resolve(strict=True) for arg in sys.argv[1:]]
    with tempfile.TemporaryDirectory(prefix="aura18-differential-") as folder:
        old,new = (observations(exe,Path(folder)/v,v) for exe,v in zip(binaries,("AURA17","AURA18")))
        if old!=new:
            for i,(a,b) in enumerate(zip(old,new)):
                if a!=b:
                    sys.exit(f"Observation {i} differs\n{a}\n{b}")
            sys.exit("Different trace lengths")
        digest = hashlib.sha256(json.dumps(new,separators=(",",":")).encode()).hexdigest()
        print(f"PASS 11: V1.7 and V1.8, 10 pure transitions, {len(new)} identical observations; sha256={digest}")
        print(new[-1])
