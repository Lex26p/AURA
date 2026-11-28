"""Reproducible path/SSA checks for new, finite structural Core0 programs."""
import copy
import json
from pathlib import Path
import random
import sys
import tempfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from w1 import frontend
from w1.wire import cj1
from w2.semantic import compile_result
from w2.tests import programs as p
from w3.graph import build_function, check_function
from w3.wire import Problem


def lower_graph(pkg, path):
    path.write_bytes(cj1.encode(pkg))
    sir = compile_result(frontend.load(path, revision=pkg["revisionID"])).model()
    fn = build_function(sir["functions"][0], sir)
    check_function(fn)
    return fn


def cyclic(seed):
    rng = random.Random(seed)
    names = ["b" + str(i) for i in range(3 + seed % 7)]
    blocks = [p.block("start", [], p.br("init", names[0], {"u8": seed}))]
    for i, name in enumerate(names):
        carried = p.bp(name, "carried")
        node = "copy" + str(i)
        fallthrough = p.edge(names[(i + 1) % len(names)], p.v(node))
        other = p.edge(rng.choice([*names, "stop"]), carried)
        branch = p.n("select" + str(i), "condbr", p.p("flag"), fallthrough, other)
        blocks.append(p.block(name, [p.n(node, "copy", carried)], branch, [p.param("carried", "U8")]))
    blocks.append(p.block("stop", [], p.ret(p.bp("stop", "carried")), [p.param("carried", "U8")]))
    return p.one("g" + str(seed), [p.fn("run", [p.param("flag", "Bool")], "U8", blocks)])


def must_reject(fn, code):
    try:
        check_function(fn)
    except Problem as exc:
        if exc.code == code:
            return
        raise AssertionError((exc.code, exc.rule, exc.field)) from exc
    raise AssertionError("expected " + code)


def strict_wire(path):
    array = p.n("unused", "array.make", {"array": 1, "element": "U8"}, [{"u8": 0}])
    pkg = p.one("strictWire", [p.linear("run", [], "Unit", [array], p.unit())])
    original = lower_graph(pkg, path)
    fn = copy.deepcopy(original)
    values = {v["id"]: v for v in fn["values"]}
    # Replace the entire type so that the Python object cannot alias the node type.
    values["v:unused"]["type"] = {"array": True, "element": "U8"}
    must_reject(fn, "TypeMismatch")
    fn = copy.deepcopy(original)
    value = next(v for v in fn["values"] if v["id"] == "lit:u8:0")
    value["definition"]["literal"] = {"u8": False}
    must_reject(fn, "InvalidSSA")
    fn = copy.deepcopy(original)
    value = next(v for v in fn["values"] if v["id"] == "lit:u8:0")
    value["uses"][0]["operand"] = False
    must_reject(fn, "InvalidSSA")


def dead_incoming(path):
    blocks = [
        p.block("start", [], p.br("enter", "exit", {"u8": 7})),
        p.block("dead", [p.n("ghost", "copy", {"u8": 9})], p.br("notTaken", "exit", p.v("ghost"))),
        p.block("exit", [], p.ret(p.bp("exit", "n")), [p.param("n", "U8")]),
    ]
    fn = lower_graph(p.one("deadArm", [p.fn("run", [], "U8", blocks)]), path)
    finish = next(b for b in fn["blocks"] if b["id"] == "exit")
    incoming = finish["terminator"]["dependencies"]["control"]["incoming"]
    if len(finish["incoming"]) != 2 or incoming != ["edge:enter:jump"]:
        raise AssertionError("unreachable predecessor must remain structural without an executable control dependency")


def run():
    evidence = {"seedRange": [0, 39], "programs": 0, "blocks": 0, "edges": 0, "backedges": 0}
    with tempfile.TemporaryDirectory(prefix="aura-w3-cfg-") as tmp:
        path = Path(tmp) / "generated.cj1"
        for seed in range(40):
            fn = lower_graph(cyclic(seed), path)
            evidence["programs"] += 1
            evidence["blocks"] += len(fn["blocks"])
            evidence["edges"] += len(fn["edges"])
            evidence["backedges"] += len(fn["cfg"]["backedges"])
        strict_wire(path)
        dead_incoming(path)
    evidence.update(strictWireMutationsRejected=3, unreachablePredecessorVerified=True)
    return evidence


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
