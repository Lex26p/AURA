"""Check R7 callback boundaries and ownership diagnostics through the public build command."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from allocation_contracts import ROOT, load, sha


def cases():
    mixed = ROOT / "fixtures/core1/r7/mixedTasks.cj1"
    for worker in ("later", "twice"):
        model = load(mixed)
        fn = next(f for f in model["modules"][0]["functions"] if f["id"] == worker)
        fn["unsafe"] = {"effects": ["memory"]}
        yield "unsafe-task-" + fn["task"]["kind"], model, "UnsafeCallbackContract"

    model = load(ROOT / "examples/system/interruptEvent.cj1")
    handler = next(f for f in model["modules"][0]["functions"] if "interrupt" in f)
    handler["unsafe"] = {"effects": []}
    yield "unsafe-interrupt", model, "UnsafeCallbackContract"

    model = load(mixed)
    functions = model["modules"][0]["functions"]
    helper = {"id": "helper", "ops": [], "params": [{"id": "v", "type": "U8"}],
              "public": True, "result": "U8", "ret": "v", "unsafe": {"effects": ["memory"]}}
    forward = {"id": "forward", "params": [{"id": "v", "type": "U8"}],
               "public": True, "result": "U8", "ret": "value",
               "ops": [{"op": "unsafe", "id": "ack", "effects": ["memory"], "ops": [
                   {"op": "call", "id": "value", "function": "app.helper", "arg": "v"}]}]}
    functions.extend([helper, forward])
    worker = next(f for f in functions if f["id"] == "twice")
    worker["ops"].insert(0, {"op": "call", "id": "indirect", "function": "app.forward", "arg": "input"})
    yield "transitive-unsafe-worker", model, "SystemWorkerConflict"

    model = load(ROOT / "fixtures/core1/r7/scopedExternal.cj1")
    main = model["modules"][0]["functions"][0]
    main["ops"] = main["ops"][0]["ops"]
    yield "unsafe-call-without-caller-block", model, "UnsafeCallRequiresBlock"

    model = load(ROOT / "examples/system/rawPointer.cj1")
    ops = model["modules"][0]["functions"][0]["ops"][0]["ops"]
    ops.insert(3, {"op": "mem.move", "id": "successor", "source": "record"})
    yield "pointer-after-region-move", model, "StalePointer"

    file_example = ROOT / "examples/system/linuxFile.cj1"
    model = load(file_example)
    main = model["modules"][0]["functions"][0]
    main["ops"].append({"op": "const", "id": "doneEdge", "type": "U8", "value": 0})
    main["ret"] = "doneEdge"
    yield "unclaimed-descriptor-result", model, "UnclaimedSystemResult"

    model = load(file_example)
    branches = model["modules"][0]["functions"][0]["ret"]
    branches["else"]["ops"].insert(0, {"op": "sys.value", "id": "impossible", "source": "duplicate"})
    yield "success-value-on-error-branch", model, "InvalidSysResult"


def run_case(case_id, model, expected, compiler, directory):
    source = directory / "input.cj1"
    source.write_text(json.dumps(model, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    target = directory / "image"
    run = subprocess.run(["sh", ROOT / "aura", "build", source, "--compiler", compiler,
                          "--output", target], capture_output=True, timeout=240)
    report = json.loads(run.stdout)
    diagnostics = report["diagnostics"]
    products = sorted(p.name for p in directory.glob("image*"))
    passed = (run.returncode == 1 and not run.stderr and report["status"] == "Rejected"
              and report["stage"] == "system" and report["lastAccepted"] == "frontend"
              and not report["published"] and not products and len(diagnostics) == 1
              and diagnostics[0]["code"] == expected and bool(diagnostics[0]["detail"]))
    return {"id": case_id, "expected": expected, "sourceHash": sha(source), "exit": run.returncode,
            "stderr": run.stderr.decode(), "diagnostics": diagnostics, "products": products,
            **{k: report[k] for k in ("status", "stage", "lastAccepted", "published")}, "pass": passed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT / "build/core1/r7/compiler/core1c")
    parser.add_argument("--report", type=Path, default=ROOT / "build/core1/r7/edges.json")
    args = parser.parse_args()
    results = []
    for case_id, model, expected in cases():
        with tempfile.TemporaryDirectory() as directory:
            try:
                row = run_case(case_id, model, expected, args.compiler, Path(directory))
            except (KeyError, ValueError, OSError, subprocess.SubprocessError) as exc:
                row = {"id": case_id, "expected": expected, "pass": False, "error": str(exc)}
        results.append(row)
        print(case_id, "PASS" if row["pass"] else row, flush=True)
    ok = all(row["pass"] for row in results)
    report = {"format": "AURA.Core1.SystemEdges/1", "compiler": sha(args.compiler),
              "pass": ok, "cases": results}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
