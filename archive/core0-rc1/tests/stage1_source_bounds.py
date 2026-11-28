"""Count single canonical function definitions without splitting calls or compiling."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))


def sizes(value):
    # W8.5 tape has a node for every object member key. W8.6's DOM
    # interns equal strings and allocates fresh nodes for other values.
    strings = set()
    tape = dom = 0
    stack = [value]
    while stack:
        item = stack.pop()
        tape += 1
        if isinstance(item, str):
            strings.add(item)
        elif item is not None:
            dom += 1
            if isinstance(item, dict):
                stack.extend(item.keys())
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
    raw = json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
    return {"id":value["id"],"definitionBytes":len(raw),"tapeNodes":tape,
            "sourceDomHandlesLowerBound":dom+len(strings)}


def measure():
    result = {}
    for name in ("frontend","semantic","backend","driver","integer"):
        path = ROOT/("native/cj1/uint-token.cj1" if name=="integer" else f"native/{name}/{name}.cj1")
        p = json.loads(path.read_bytes())
        defs = [sizes(fn) for m in p["modules"] for fn in m["definitions"] if fn["kind"]=="function"]
        result[name] = {
            "definitions":len(defs),"maxByteDefinition":max(defs,key=lambda d:d["definitionBytes"]),
            "minByteDefinition":min(defs,key=lambda d:d["definitionBytes"]),
            "over16KiB":sum(d["definitionBytes"]>16384 for d in defs),
            "over2048TapeNodes":sum(d["tapeNodes"]>2048 for d in defs),
            "over8192SourceHandles":sum(d["sourceDomHandlesLowerBound"]>8192 for d in defs),
        }
    return result


def probe(result,budget):
    from native.semantic.build import make_module
    from native.semantic import abi
    from native.semantic.api import Session
    from native.backend.api import Backend
    from w1.wire import cj1, Failure
    from w3.wire import Problem
    from w5.inputs import open_project
    # W1 Bootstrap supplies the verified FrontendResult, exclusively to measure
    # the *next* native limit independently of W8.5's smaller input arena.
    for component in ("frontend","semantic","backend","driver"):
        p = json.loads((ROOT/f"native/{component}/{component}.cj1").read_bytes())
        rows = {fn["id"]:fn for m in p["modules"] for fn in m["definitions"]}
        target = result[component]["maxByteDefinition"]["id"]
        raw,imports = make_module([rows[target]],rows,p["project"]["id"])
        info = {"function":target,"singleDefinitionPackageBytes":len(raw),"importContracts":len(imports)}
        result[component]["isolatedProbe"] = info
        with TemporaryDirectory() as folder:
            folder = Path(folder)
            path = folder/"record.cj1"
            path.write_bytes(raw)
            front = open_project(path,folder)
            backend = None
            with Session(**({"budget":budget} if budget else {})) as sem:
                step = "semanticInput"
                try:
                    sem.capture(front.model())
                    step = "semantic"
                    sir = sem.result(front)
                    with Backend(budget=budget) as backend:
                        step = "oir"
                        oir = backend.oir(sir)
                        step = "mir"
                        mir = backend.mir(oir)
                        step = "assembly"
                        info["assemblyBytes"] = len(backend.assembly(mir).encode())
                    info["status"] = "Accepted"
                except (Failure,Problem) as exc:
                    info["stop"] = step
                    info["diagnostic"] = exc.report()["diagnostic"]
                info["semanticFinalHandleCursor"] = sem.arena.mem[abi.NEXT]
                arena = backend.arena if backend is not None else sem.arena
                info["effectiveBudgetOverride"] = budget
                info["stopArena"] = {name:arena.mem[i] for name,i in (
                    ("handles",abi.NEXT),("pool",abi.POOL),("remainingWork",abi.BUDGET),("fault",abi.FAULT))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output",type=Path)
    parser.add_argument("--probe",action="store_true")
    parser.add_argument("--budget",type=int)
    args = parser.parse_args()
    result = measure()
    if args.probe:
        probe(result,args.budget)
    raw = json.dumps(result,indent=2,sort_keys=True)+"\n"
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(raw,encoding="utf-8",newline="\n")
    print(raw,end="")
