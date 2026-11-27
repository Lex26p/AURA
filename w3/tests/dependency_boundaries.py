"""The observable prefix at a nonreturning call and a port with a hard-stop exit."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from w1.frontend import load
from w2.semantic import compile_result
from w2.tests import programs as c
from w3.dependencies import check_dependencies, check_lowering_dependencies, decorate, nodes
from w3.graph import build_function
from w3.calls import summarize, decorate_calls, check_calls
from w3.wire import Problem


def check_boundaries():
    remote = c.p("cell")
    local = c.v("slot")
    spin = c.fn("wait", [], "Unit", [c.block("again", [], c.br("forever", "again"))])
    body = [
        c.n("slot", "stack.place", "U8"),
        c.n("seed", "ref.store", local, {"u8": 19}),
        c.n("loan", "borrow.read", local),
        c.n("before", "ref.load", remote),
        c.n("checkedBefore", "u8.mul.checked", {"u8": 190}, {"u8": 2}),
        c.call("enter", "wait"),
        c.n("between", "ref.load", remote),
        c.n("checkedAfter", "u8.sub.checked", {"u8": 0}, {"u8": 1}),
        c.n("close", "borrow.end", c.v("loan")),
        c.n("badge", "result.err", "U8.Overflow", "Overflow"),
        c.n("report", "port.emit034", c.v("badge")),
        c.n("last", "ref.load", remote),
        c.n("overwrite", "ref.store", local, {"u8": 5}),
    ]
    run = c.linear("run", [c.param("cell", c.ref("read", "outside"))], "Unit", body, c.unit(),
                   regions=["outside"], effects=[c.eff("Read", "outside"), {"kind": "Emit", "port": "stdout"}])
    package = c.one("prefixAtExit", [run, spin], ports=["stdout034/1"])
    sir, graphs, summaries = lower_call_graph(package)
    source = next(f for f in sir["functions"] if f["id"][-1] == "run")
    fn = next(f for f in graphs if f["id"][-1] == "run")
    assert summaries[("prefixAtExit", "app", "wait")] == {"mayNotReturn": True, "errors": []}
    decorate(fn, source)
    check_dependencies(fn)
    check_lowering_dependencies(fn, source)
    operations = {node["id"]: node for block in fn["blocks"] for node in nodes(block)}
    assertions = [
        ("before", "enter", "error", "read-at-possible-stop"),
        ("enter", "between", "error", "read-at-possible-stop"),
        ("seed", "enter", "publication", "state-at-possible-stop"),
        ("loan", "enter", "publication", "state-at-possible-stop"),
        ("enter", "close", "publication", "state-at-possible-stop"),
        ("checkedBefore", "enter", "error", "outcome-order"),
        ("enter", "checkedAfter", "error", "outcome-order"),
        ("between", "report", "effect", "read-at-port"),
        ("report", "last", "effect", "read-at-port"),
        ("report", "overwrite", "publication", "state-at-possible-stop"),
    ]
    for first, second, group, kind in assertions:
        edges = operations["op:" + second]["dependencies"][group]
        if not any(e["from"] == "op:" + first and e["kind"] == kind for e in edges):
            raise AssertionError((first, second, group, kind, edges))

    # Recompute every dependency after moving a read to the far side of the
    # nonreturning call. A well-formed new OIR may still violate its source.
    changed = deepcopy(fn)
    schedule = changed["blocks"][0]["operations"]
    read = next(n for n in schedule if n["id"] == "op:before")
    schedule.remove(read)
    index = next(i for i, n in enumerate(schedule) if n["id"] == "op:enter")
    schedule.insert(index + 1, read)
    decorate(changed, source)
    check_dependencies(changed)
    try:
        check_lowering_dependencies(changed, source)
    except Problem as exc:
        if exc.code != "InvalidLowering":
            raise
        return {"prefixEdges": assertions, "reorderedRead": exc.code, "field": exc.field,
                "totalCalls": check_total_calls()}
    raise AssertionError("moving an observable read past a nonreturning call changed the source prefix")



def lower_call_graph(package):
    with TemporaryDirectory() as folder:
        path = Path(folder) / "program.cj1"
        path.write_bytes(c.cj1.encode(package))
        sir = compile_result(load(path, revision=package["revisionID"])).model()
    graphs = [build_function(f, sir) for f in sir["functions"]]
    source_summary = summarize(sir["functions"], operational=False)
    operational_summary = summarize(graphs, operational=True)
    if operational_summary != source_summary:
        raise AssertionError("source and operational continuation analyses differ")
    for f in graphs:
        decorate_calls(f, source_summary)
        check_calls(f, operational_summary)
    return sir, graphs, source_summary


def check_total_calls():
    param = lambda name: c.param(name, "U8")
    leaf = c.linear("leaf", [param("x")], "U32", [c.n("wide", "u8.widen", c.p("x"))], c.ret(c.v("wide")))
    forward = c.linear("forward", [param("x")], "U32", [c.call("f", "leaf", c.p("x"))], c.ret(c.v("f")))
    risky = c.linear("risky", [param("x")], "Unit", [c.n("test", "u8.mul.checked", c.p("x"), c.p("x"))], c.unit())
    opaque = c.linear("opaque", [], "Unit", [
        c.n("bytes", "array.make", {"array": 1, "element": "U8"}, [{"u8": 1}]),
        c.n("out", "port.write", c.v("bytes"))], c.unit(), effects=[{"kind": "Emit", "port": "stdout"}])
    body = [c.call("first", "forward", c.p("left")), c.call("second", "forward", c.p("right")),
            c.call("possibleError", "risky", c.p("left")), c.call("output", "opaque"),
            c.n("compare", "u32.eq", c.v("first"), c.v("second"))]
    run = c.linear("run", [param("left"), param("right")], "Bool", body, c.ret(c.v("compare")),
                   effects=[{"kind": "Emit", "port": "stdout"}])
    package = c.one("totalCalls", [run, leaf, forward, risky, opaque], ports=["stdout.bytes/1"])
    sir, graphs, summary = lower_call_graph(package)
    f = next(f for f in graphs if f["id"][-1] == "run")
    src = next(f for f in sir["functions"] if f["id"][-1] == "run")
    decorate(f, src)
    check_dependencies(f)
    schedule = f["blocks"][0]["operations"]
    calls = {n["id"]: n["callBoundary"] for n in schedule if n["opcode"] == "call"}
    assert calls["op:first"] == calls["op:second"] == {"mayNotReturn": False, "errors": []}
    assert calls["op:possibleError"] == {"mayNotReturn": False, "errors": ["Overflow"]}
    assert calls["op:output"]["mayNotReturn"] and "ShortWrite" in calls["op:output"]["errors"]
    for group in ("memory", "error", "effect", "publication"):
        assert all(e["from"] != "op:first" for e in schedule[1]["dependencies"][group])
    schedule[0], schedule[1] = schedule[1], schedule[0]
    check_dependencies(f)
    check_lowering_dependencies(f, src)
    damaged = deepcopy(f)
    next(n for n in damaged["blocks"][0]["operations"] if n["id"] == "op:output")["callBoundary"]["mayNotReturn"] = False
    try:
        check_calls(damaged, summary)
    except Problem as exc:
        assert exc.code == "InvalidCallBoundary"
        return {"calls": calls, "reordered": ["op:second", "op:first"], "forged": exc.code}
    raise AssertionError("validator trusted a forged continuation summary")
