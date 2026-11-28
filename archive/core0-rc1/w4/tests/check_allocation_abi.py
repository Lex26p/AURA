"""Reproduce the allocation and ABI evidence from the committed example packages."""
from collections import Counter
from copy import deepcopy
import argparse
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

from w1.frontend import load
from w2.semantic import compile_result
from w3.api import build as lower
from w3.wire import Problem
from w4.allocation_check import check_plan
from w4.layout import allocate, check_stack_paths
from w4.machine_checks import check_machine
from w4.model import machine_function
from w4.select_x64 import select_function
from w4.tests import native

ROOT = Path(__file__).resolve().parents[2]


def observe_failure(record, name, expected, verify):
    try:
        verify()
    except Problem as failure:
        if failure.code != expected:
            raise AssertionError((name, expected, failure.code, failure.rule)) from failure
        record.append({"fault":name, "diagnostic":failure.code, "rule":failure.rule, "location":failure.field})
    else:
        raise AssertionError(f"{name} passed validation")


def plan_faults(case):
    fn, oir, m = case
    original = m["plan"]
    results = []

    def test(name, code, change):
        p = deepcopy(original)
        change(p)
        observe_failure(results, name, code, lambda: check_plan(fn, oir, p))

    def collide(p):
        homes = p["values"]
        for v, others in p["interference"].items():
            if homes[v]["kind"] == "reg":
                for other in others:
                    if homes[other]["kind"] == "reg":
                        homes[v]["reg"] = homes[other]["reg"]
                        return
        raise AssertionError("need two interfering register homes")

    def overlap(p):
        a,b = list(p["saved"].values())[:2]
        p["slots"][a]["offset"] = p["slots"][b]["offset"]

    def forget_call(p):
        next(row for row in p["acrossCalls"].values() if row).pop()

    def caller_saved(p):
        next(h for h in p["values"].values() if h["kind"]=="reg")["reg"] = "rcx"

    def tamper_range(p):
        next(info for info in p["valueInfo"].values() if info["ranges"])["ranges"].clear()

    test("overlapping live register homes","InvalidAllocation",collide)
    test("overlapping physical slots","InvalidStackSlot",overlap)
    test("missing value live across call","InvalidAllocation",forget_call)
    test("permanent caller-saved home","InvalidRegister",caller_saved)
    test("erased SSA interval","InvalidAllocation",tamper_range)
    return results


def machine_faults(arguments, narrow):
    results = []

    def test(case, name, code, change):
        fn, oir, orig = case
        m = deepcopy(orig)
        change(m)
        observe_failure(results, name, code, lambda: check_machine(m, fn, oir))

    def wrong_stack_arg(m):
        n = next(i for b in m["blocks"] for i in b["instructions"]
                 if i["operands"] == ["QWORD PTR [rsp]", "rax"])
        n["operands"][1] = "rdx"

    def wrong_saved_restore(m):
        exit_ = next(b for b in m["blocks"] if b["role"]=="epilogue")
        a,b = exit_["instructions"][:2]
        a["operands"][1] = b["operands"][1]

    def high_lanes(m):
        n = next(i for i in m["blocks"][0]["instructions"] if i["operands"]==["eax","dil"])
        n["mnemonic"],n["operands"] = "mov",["eax","edi"]

    def stack_pointer(m):
        entry = m["blocks"][0]["instructions"]
        n = deepcopy(entry[-1])
        n["mnemonic"],n["operands"] = "mov",["rsp","rax"]
        entry.insert(-1,n)

    def guard_return(m):
        exit_ = next(b for b in m["blocks"] if b["role"]=="epilogue")
        exit_["instructions"][-2]["operands"] = ["rcx"]

    test(arguments, "wrong source of seventh argument", "InvalidABI", wrong_stack_arg)
    test(arguments, "incorrect nonvolatile restore slot", "InvalidABI", wrong_saved_restore)
    test(arguments, "stack pivot during parameter capture", "InvalidFrame", stack_pointer)
    test(arguments, "pop into wrong register before RET", "InvalidReturn", guard_return)
    test(narrow, "undefined high input lanes retained in U8 home", "InvalidABI", high_lanes)
    return results


def host():
    os_info = platform.freedesktop_os_release()
    versions = {program:subprocess.check_output([program,"--version"],text=True).splitlines()[0]
                for program in ("gcc","as","ld")}
    return {"os":os_info["PRETTY_NAME"],"kernel":platform.release(),"machine":platform.machine(),
            "python":platform.python_version(),**versions}


def run(out):
    alloc_packages,abi_packages = [],[]
    pressure = arguments = narrow = None
    totals = Counter()
    for stage in ("w2","w3","w4"):
        for package in sorted((ROOT/stage/"examples").glob("*.cj1")):
            r = json.loads(package.read_bytes())["revisionID"]
            oir = lower(compile_result(load(package, revision=r))).model()
            plans = {}
            sample = {"source":package.relative_to(ROOT).as_posix(),"root":oir["root"],
                      "revision":r,"oirHash":oir["oirHash"],"functions":len(oir["functions"])}
            al = Counter()
            ab = Counter()
            for fn in oir["functions"]:
                p = allocate(fn,oir)
                check_plan(fn,oir,p)
                m = machine_function(fn,oir,p,select_function(fn,oir,p))
                check_machine(m,fn,oir)
                plans[tuple(fn["id"])] = p
                case = (fn,oir,m)
                if stage=="w4" and package.stem=="pressure" and fn["id"][-1]=="run":
                    pressure = case
                if stage=="w4" and package.stem=="arguments" and fn["id"][-1]=="run":
                    arguments = case
                if narrow is None and fn["signature"]["parameters"]:
                    first = fn["signature"]["parameters"][0]
                    if first["type"]=="U8" and p["abi"]["result"]!="hidden" and p["values"]["p:"+first["id"]]["kind"]=="reg":
                        narrow = case
                al["interferencePairs"] += sum(len(xs) for xs in p["interference"].values())//2
                al["values"] += len(p["values"])
                al["registerHomes"] += sum(h["kind"]=="reg" for h in p["values"].values())
                al["spillSlots"] += sum(s["kind"]=="spill" for s in p["slots"].values())
                al["stagedEdges"] += sum(any(slots) for slots in p["edgeTemps"].values())
                al["liveAcrossCallValues"] += sum(len(xs) for xs in p["acrossCalls"].values())
                al["largestFrameBytes"] = max(al["largestFrameBytes"],p["frameBytes"])
                ab["hiddenResults"] += p["abi"]["result"]=="hidden"
                ab["indirectFormals"] += len(p["incomingPointers"])
                ab["stackFormals"] += sum(a["kind"]=="stack" for a in p["abi"]["arguments"])
                ab["calls"] += len(p["acrossCalls"])
                ab["saveRestorePairs"] += len(p["saved"])
                ab["machineInstructions"] += sum(len(b["instructions"]) for b in m["blocks"])
                ab["maxOutgoingBytes"] = max(ab["maxOutgoingBytes"],p["outgoingBytes"])
            paths = check_stack_paths(oir,plans)
            al["longestStackPathBytes"] = max(paths.values(),default=0)
            totals["functions"] += sample["functions"]
            totals["packages"] += 1
            alloc_packages.append({**sample,**al})
            abi_packages.append({**sample,**ab})

    assert pressure and arguments and narrow
    al_bad = plan_faults(pressure)
    abi_bad = machine_faults(arguments,narrow)
    # A real C peer and assembler canary use the exported machine symbol.
    from w4.tests.accept import Corpus, views
    with tempfile.TemporaryDirectory(prefix="aura-w4-abi-") as folder:
        corpus = Corpus(folder)
        external = corpus.native("arguments",lambda lib,graph:native.ABI(lib,folder))
        pressed = views(corpus)
    metadata = {"status":"Accepted","command":"python3 -B -m w4.tests.check_allocation_abi",
                "environment":host(),"scope":dict(totals)}
    allocation = {**metadata,"checks":[
        "Recompute block liveness by per-value predecessor propagation and forward ranges",
        "Derive interference, including simultaneous block definitions and checked-edge payloads",
        "Check register classes, call-surviving values, addressable owners and literal rematerialization",
        "Check typed slot extents, physical alignment, disjointness and parallel-copy staging",
        "Bound every static call path including the return address and saved frame pointer",
        "Locate actual spill stores and reloads under register pressure"],
        "packages":alloc_packages,"pressure":pressed,"negativeTests":al_bad}
    abi = {**metadata,"checks":[
        "Check the closed prologue and epilogue, preserving each used nonvolatile GPR",
        "Simulate scalar byte lanes, unknown high argument bits, incoming stack args and aggregate captures",
        "Trace hidden result addresses, direct and indirect returns, per-call actuals and caller-clobbered values",
        "Check fixed aligned stack, local slot bounds and permitted outgoing locations",
        "Require a live flag producer with the conditional consumer's OIR origin",
        "Execute register and stack argument probes, a native C caller and a nonvolatile register canary"],
        "packages":abi_packages,"negativeTests":abi_bad,
        "systemABIWitness":{"source":"w4/tests/native.py::ABI","package":"w4/examples/arguments.cj1",
                           "oirHash":arguments[1]["oirHash"],"measurement":external,
                           "scope":"Linux x86-64 test-only GNU as and ld shared object. GCC C peer and handwritten assembler call AURA; ctypes invokes 1, 6 and 9 argument exports."}}
    for name,obj in (("allocation-protocol",allocation),("abi-protocol",abi)):
        path = out/(name+".json")
        path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+"\n",encoding="utf8")
    print(json.dumps({"status":"Accepted",**totals,"allocationNegatives":len(al_bad),
                      "abiNegatives":len(abi_bad),"systemABI":external}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,default=ROOT/"w4"/"tests")
    run(parser.parse_args().out)
