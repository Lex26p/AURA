"""Assertions against SIR bytes, sealed W0 observations and independent process output."""
import copy
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from unittest.mock import patch

from jsonschema import Draft202012Validator
from w1 import frontend
from w1.wire import BASELINE, Failure, ROOT, cj1, verify_baseline
from w2.numeric import evaluate
from w2.semantic import compile_result
from w2.validator import validate_sir
from programs import EXAMPLES, growth

DIAG = Draft202012Validator(cj1.data("schemas/diagnostic.json"))


def expect(condition, message, observed=None):
    if not condition:
        raise AssertionError(f"{message}; observed {observed!r}")


def diag(result, status, codes):
    expect(result["status"] == status, "status " + status, result)
    item = result["diagnostic"]
    DIAG.validate(item)
    expect(item["code"] in codes.split("|"), "diagnostic " + codes, item)
    return item


def seal_hash(sir):
    body = {k: v for k, v in sir.items() if k != "sirHash"}
    wire = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    return "sha256:" + hashlib.sha256(b"aura:sir:1\0" + wire).hexdigest()


class Inputs:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.built = {}

    def source(self, pkg):
        path = self.folder/(pkg["revisionID"][7:]+".cj1")
        if not path.exists():
            path.write_bytes(cj1.encode(pkg))
        return path, frontend.load(path, revision=pkg["revisionID"])

    def build(self, name):
        if name not in self.built:
            pkg = EXAMPLES[name]()
            path = ROOT/"w2"/"examples"/(name+".cj1")
            expect(path.read_bytes() == cj1.encode(pkg), "distributed example reproducibility", name)
            source = frontend.load(path, revision=pkg["revisionID"])
            result = compile_result(source)
            sir = result.model()
            expect(validate_sir(sir, source)["status"] == "Accepted", "independent validation", name)
            self.built[name] = source, result, sir
        return self.built[name]

    def accept(self, pkg):
        _, source = self.source(pkg)
        sir = compile_result(source).model()
        verdict = validate_sir(sir, source)
        expect(verdict["status"] == "Accepted", "validator verdict", verdict)
        return {"revision": source.revision, "sirHash": sir["sirHash"]}

    def reject(self, pkg, codes, *, frontend_only=False, budget=100000):
        if frontend_only:
            action = lambda: self.source(pkg)
        else:
            _, source = self.source(pkg)
            action = lambda: compile_result(source, budget=budget)
        items = []
        for _ in range(2):
            try:
                action()
            except Failure as exc:
                items.append(diag(exc.report(), "Rejected", codes))
            else:
                raise AssertionError("expected rejection: " + codes)
        expect(items[0] == items[1], "stable structured diagnostic", items)
        return {"stageBoundary": "W1" if frontend_only else "W2", "diagnostic": items[0]}


def functions(sir):
    return {f["id"][-1]: f for f in sir["functions"]}


def nodes(fun):
    for b in fun["blocks"]:
        yield from b["operations"]
        yield b["terminator"]


def example(inputs, name):
    source, result, sir = inputs.build(name)
    expect((sir["format"],sir["revision"],sir["root"],sir["project"]) ==
           ("AURA.SIR/1",source.revision,source.root,source.project), "source pin", sir["format"])
    expect(seal_hash(sir) == sir["sirHash"] == result.sir_hash, "independent hash", result.sir_hash)
    wanted = {}
    for pkg in source.model()["packages"]:
        for mod in pkg["modules"]:
            for definition in mod["definitions"]:
                if definition["kind"] != "function":
                    continue
                for b in definition["body"]["blocks"]:
                    for op in b["operations"]+[b["terminator"]]:
                        origin = (pkg["project"]["id"],pkg["revisionID"],mod["id"],definition["id"],b["id"],op["id"])
                        wanted[origin] = op
    observed = set()
    for fun in sir["functions"]:
        for b in fun["blocks"]:
            for node in b["operations"]+[b["terminator"]]:
                o = node["origin"]
                key = tuple(o[k] for k in ("project","revision","module","definition","block","node"))
                original = wanted[key]
                expect([node["op"],node["version"],node["args"]] == [original[k] for k in ("op","version","args")],
                       "lossless operation identity, revision and argument order", o)
                expect((o["op"],o["version"]) == (node["op"],node["version"]), "origin opcode", o)
                expect(key not in observed, "unique source origin", key)
                observed.add(key)
                if b["id"] in fun["flow"]["reachable"]:
                    expect(isinstance(node["memory"],dict), "reachable node memory evidence", o)
    expect(observed == set(wanted), "all source nodes have typed origins")
    indexed = {(o["project"],o["revision"],o["module"],o["definition"],b["block"],nid)
               for o in sir["originMap"] for b in o.get("blocks",[])
               for nid in b["operations"]+[b["terminator"]]}
    expect(indexed == observed,"complete definition/block/node origin index",len(indexed))
    return {"revision":source.revision,"root":source.root,"sirHash":result.sir_hash,
            "functions":len(sir["functions"]),"sourceNodes":len(wanted),"bytes":len(result.export_result())}


def catalog(inputs):
    actual = set()
    for name in EXAMPLES:
        sir = inputs.build(name)[2]
        for fun in sir["functions"]:
            for node in nodes(fun):
                expect("type" in node and isinstance(node["operands"],list), "typed SIR operation", node["op"])
                for arg in node["operands"]:
                    expect("type" in arg and arg["type"] is not None,"typed SIR operand",arg)
                actual.add(node["op"])
    expect(actual == set(cj1.OPS),"every W0 OpID exercised",sorted(set(cj1.OPS)-actual))
    return {"opIDs":sorted(actual),"count":len(actual)}


def effects(inputs):
    source, _, sir = inputs.build("relay")
    table = functions(sir)
    data = {}
    for name, region in (("touch","storage"),("relay","middle"),("run","output")):
        summary = table[name]["effects"]
        pair = [{"kind":kind,"region":region} for kind in ("Read","Write")]
        expect(summary["total"] == pair,"exact transitive region substitution",summary)
        expect(summary["direct"] == (pair if name=="touch" else []),"direct effects",summary)
        expect(summary["transitive"] == ([] if name=="touch" else pair),"callee effects",summary)
        if name != "touch":
            call = next(x for x in nodes(table[name]) if x["op"]=="call")
            target = ["relay","sensor","touch"] if name=="relay" else ["relay","app","relay"]
            expect(call["callee"] == target and target in summary["callees"],"resolved call identity",call["callee"])
        data[name] = summary
    touch = {n["id"]:n for n in nodes(table["touch"])}
    expect(touch["before"]["effects"] == touch["after"]["effects"] == [{"kind":"Read","region":"storage"}],
           "read of same address on both sides of a write carries an effect")
    expect(touch["update"]["effects"] == [{"kind":"Write","region":"storage"}],"observable intervening store")
    expect(touch["before"]["memory"] != touch["after"]["memory"],"read-state version changed by write")
    peek = functions(inputs.build("reborrow-call")[2])
    expect(peek["peek"]["effects"]["total"] == [{"kind":"Read","region":"inbox"}],
           "foreign read in pure-looking callee", peek["peek"]["effects"])
    expect(peek["run"]["effects"]["total"] == [], "caller owns isolated local region", peek["run"]["effects"])
    io = functions(inputs.build("ports")[2])["run"]
    emit = [{"kind":"Emit","port":"stdout"}]
    write = next(n for n in nodes(io) if n["op"]=="port.write")
    expect(write["effects"] == emit and set(write["errors"]) == {"ShortWrite","WriteFailure"},
           "external effect carries its error outcomes",write)
    expect(io["effects"]["total"] == emit and {"ShortWrite","WriteFailure"} <= set(io["effects"]["errors"]),
           "external summary and errors",io["effects"])
    return {"callChain":data,"readOnly":peek["peek"]["effects"],"foreignIO":io["effects"]}


def observe_piecewise(function, value):
    """Bounded observation of this fixture's numeric/Result SIR fragment for the W0 oracle."""
    blocks = {b["id"]:b for b in function["blocks"]}
    current = function["entry"]
    fn_args = {function["signature"]["parameters"][0]["id"]:value}
    temps, block_args = {}, {}
    def operand(arg):
        if "block" in arg: return block_args[(arg["block"],arg["param"])]
        if "param" in arg: return fn_args[arg["param"]]
        if "node" in arg: return temps[arg["node"]]
        return arg["u8"]
    for _ in range(len(blocks)):
        b = blocks[current]
        for node in b["operations"]:
            args = node["args"]
            if node["op"] == "result.ok":
                temps[node["id"]] = {"ok":operand(args[1])}
            else:
                temps[node["id"]] = evaluate(node["op"],[operand(arg) for arg in args])
        term = b["terminator"]
        args = term["args"]
        out = operand(args[0])
        if term["op"] == "return":
            return out
        expect(term["op"] == "result.propagate","expected explicit error routing",term)
        if "err" in out:
            target = next(r["to"] for r in args[2] if r["from"]==out["err"])
            failed = next(n for n in b["operations"] if n["id"] == args[0]["node"])
            return {"err":target,"at":failed["origin"]["op"].split(".")[1]}
        dest = blocks[args[1]["target"]]
        payloads = [out["ok"]]+[operand(x) for x in args[1]["args"]]
        for form,val in zip(dest["parameters"],payloads,strict=True):
            block_args[(dest["id"],form["id"])] = val
        current = dest["id"]
    raise AssertionError("numeric fixture exceeded its acyclic block bound")


def numeric(inputs):
    pkg = cj1.data("fixtures/positive/piecewise.json")
    _, source = inputs.source(pkg)
    sir = compile_result(source).model()
    fun = functions(sir)["twiceMinusOne"]
    u8 = cj1.data("oracle/u8.json")
    expect([r["n"] for r in u8] == list(range(256)), "oracle covers U8")
    actual = [observe_piecewise(fun,r["n"]) for r in u8]
    for r, out in zip(u8,actual,strict=True):
        expect(out == r["expected"], "W0 piecewise vector n="+str(r["n"]),out)
    u32 = cj1.data("oracle/u32.json")
    outputs = []
    for row in u32:
        got = evaluate(row["op"],row["args"])
        expect(got == row["expected"],"W0 U32 boundary vector",row)
        outputs.append(got)
    for op, spec in cj1.OPS.items():
        if op.startswith(("u8.","u32.")):
            bound = spec["boundary"]
            expect(evaluate(op,bound["args"]) == bound["expect"], "W0 operation boundary",op)
    return {"sourceRevision":source.revision,"sirHash":sir["sirHash"],"U8":actual,"U32":outputs,
            "n0":actual[0],"n127":actual[127],"n128":actual[128]}


def baselines():
    count = verify_baseline()
    report = (ROOT/"W1_ACCEPTANCE.md").read_text(encoding="utf-8")
    hashes = dict(re.findall(r"(?m)^\| (\w+\.py) \| ([0-9a-f]{64}) \|$",report))
    expect(set(hashes)=={p.name for p in (ROOT/"w1").glob("*.py")},"list of all accepted W1 sources",hashes)
    for file, wanted in hashes.items():
        expect(hashlib.sha256((ROOT/"w1"/file).read_bytes()).hexdigest() == wanted,"W1 SHA-256",file)
    return {"W0":BASELINE,"sealedFiles":count,"W1":hashes}


def immutable(inputs):
    src,result,sir = inputs.build("branch")
    payload = result.export_result()
    copied = result.model()
    copied["functions"].clear()
    expect(result.export_result() == payload and result.model() == sir, "caller cannot mutate stored model")
    try:
        result.revision = "forged"
    except (AttributeError,dataclasses.FrozenInstanceError):
        pass
    else:
        raise AssertionError("result permits revision assignment")
    expect(type(payload) is bytes,"W3 transfer immutable bytes",type(payload).__name__)
    handoff = json.loads(payload)
    expect(validate_sir(handoff,src)["status"]=="Accepted","self-contained handoff and replay")
    return {"bytes":len(payload),"sirHash":result.sir_hash,"fields":sorted(sir)}


def distort(inputs, field, *, rehash=True):
    src,result,original = inputs.build("relay")
    sir = copy.deepcopy(original)
    fun = functions(sir)["touch"]
    ops = fun["blocks"][0]["operations"]
    a = ops[0]
    if field == "duplicate": ops[1]["id"] = a["id"]
    elif field == "operand": a["operands"] = []
    elif field == "value-type": a["type"] = "Bool"
    elif field == "args": a["args"] = [{"u32":3}]
    elif field == "unsupported": a["op"] = "arbitrary"
    elif field == "effects": a["effects"] = []
    elif field == "summary": fun["effects"]["total"] = []
    elif field == "memory": a["memory"] = {}
    elif field == "borrow": a["memory"]["after"] = {"loans":["invented"]}
    elif field == "origin": a["origin"]["node"] = "lost"
    elif field == "index": sir["originMap"] = []
    elif field == "errors": a["errors"] = ["Underflow"]
    elif field == "terminator": fun["blocks"][0]["terminator"]["op"] = "br"
    elif field == "flow": fun["flow"]["reachable"] = []
    elif field == "callee": functions(sir)["run"]["blocks"][0]["operations"][0]["callee"] = list(fun["id"])
    elif field == "contract": fun["signature"]["effects"] = []
    elif field == "root": sir["root"] = "sha256:"+"0"*64
    elif field == "revision": sir["revision"] = "sha256:"+"1"*64
    elif field == "hash": sir["sirHash"] = "sha256:"+"9"*64
    else: raise AssertionError(field)
    if rehash:
        sir["sirHash"] = seal_hash(sir)
    with patch("w2.semantic.compile_result",side_effect=AssertionError("validator called builder")):
        verdict = validate_sir(sir,src)
        repeated = validate_sir(sir,src)
    expect(verdict == repeated,"stable validator diagnostic",verdict)
    return verdict


def growth_stats(inputs):
    rows = []
    for size in (2,4,8):
        pkg = growth(size)
        t = time.perf_counter()
        _, source = inputs.source(pkg)
        middle = time.perf_counter()
        result = compile_result(source)
        end = time.perf_counter()
        sir = result.model()
        verdict = validate_sir(sir,source)
        expect(verdict["status"]=="Accepted", "validator on scaled program",verdict)
        count = sum(len(f["blocks"]) for f in sir["functions"])
        expect(count==size*(size+1) and len(sir["functions"])==size, "input scale",count)
        rows.append({"functions":size,"blocks":count,"bytes":len(result.export_result()),
                     "frontendMs":round(1000*(middle-t),3),"semanticWithValidationMs":round(1000*(end-middle),3),
                     "validateAgainMs":round(1000*(time.perf_counter()-end),3),"sirHash":result.sir_hash})
    return rows


def cli(inputs):
    source,result,_ = inputs.build("branch")
    path = ROOT/"w2/examples/branch.cj1"
    def run(family, command, args, seed="99"):
        env = dict(os.environ,PYTHONHASHSEED=seed,PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([sys.executable,"-B",str(ROOT/"w2/aura.py"),family,command,*map(str,args)],
                              env=env,cwd=ROOT,capture_output=True,timeout=120)
        expect(proc.returncode==0,"CLI "+family+" "+command,(proc.returncode,proc.stdout[:300],proc.stderr[:300]))
        return proc.stdout
    a = [path,"--revision",source.revision]
    stats = {}
    for command in ("check","types","ownership","effects","export"):
        out = run("semantic",command,a)
        decoded = json.loads(out)
        expect(bool(decoded),"CLI query returned data",command)
        stats["semantic "+command] = len(out)
        if command == "export":
            expect(decoded == result.model(),"export recreates semantic artifact")
    builds = [run("sir","build",a,seed) for seed in ("0","31","271")]
    expect(len(set(builds))==1,"byte-identical SIR across 3 independent hash seeds")
    expect(json.loads(builds[0])==result.model(),"CLI build/API equality")
    saved = inputs.folder/"saved.sir"
    saved.write_bytes(result.export_result())
    for command in ("validate","inspect"):
        out = run("sir",command,[saved,"--source",path,"--revision",source.revision])
        obj = json.loads(out)
        expect(bool(obj),"CLI SIR status",command)
        if command == "validate": expect(obj["status"]=="Accepted","CLI validation",obj)
        stats["sir "+command]=len(out)
    return {"stdoutBytes":stats,"PYTHONHASHSEED":[0,31,271],"cliBytes":len(builds[0]),
            "cliSha256":hashlib.sha256(builds[0]).hexdigest()}

