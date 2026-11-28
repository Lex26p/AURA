"""W8.6 path-sensitive memory, alias lifetime, and interprocedural effect controls."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.frontend.api import load
from w1.wire import cj1
from w2 import semantic
from w2.tests import programs as p
from native_semantic_types import observe


def cases():
    # RC1's extended fixtures import their neighbour modules by script name.
    sys.path.insert(0, str(ROOT / "w2/tests"))
    try:
        from w2.tests.extended import array_initialization, repeated_borrow, zero_iterations
    finally:
        sys.path.pop(0)
    unit_row = {"array": 65536, "element": "Unit"}
    grid = {"array": 65536, "element": unit_row}
    wide = p.one("wideLogicalIndex", [p.linear("run", [], "Unit",
                [p.n("grid", "stack.place", grid)], p.unit())])
    return [
        ("move-delivery", p.ownership(), None),
        ("read-after-move", p.ownership("reused"), "UseAfterMove"),
        ("double-move", p.ownership("double"), "UseAfterMove"),
        ("branch-moves-before-merge", p.ownership("branch"), "UseAfterMove"),
        ("move-through-backedge", p.ownership("loop"), "UseAfterMove"),
        ("nested-borrow", p.loans("nested"), None),
        ("shared-readers", p.loans("readers"), None),
        ("read-write-conflict", p.loans("readWrite"), "LoanConflict"),
        ("parent-closed-before-child", p.loans("parentEnds"), "LoanConflict"),
        ("expired-borrow", p.loans("expired"), "DeadLoan"),
        ("fresh-borrow-keeps-old-alias-dead", repeated_borrow(), "DeadLoan"),
        ("loop-reborrows", p.loans("loop"), None),
        ("all-paths-initialized", p.branch(), None),
        ("one-path-uninitialized", p.branch("one"), "Uninitialized"),
        ("zero-iteration-loop", zero_iterations(), "Uninitialized"),
        ("partial-record-initialization", p.aggregates("partial"), "Uninitialized"),
        ("array-bounds-edges", p.arrays(), None),
        ("only-success-initializes-array", array_initialization("success"), None),
        ("bounds-edge-does-not-initialize", array_initialization("bounds"), "Uninitialized"),
        ("zero-byte-grid-with-4294967296-leaves", wide, None),
        ("transitive-effects", p.chain(), None),
        ("missing-read", p.chain("missingRead"), "MissingRead"),
        ("missing-write", p.chain("missingWrite"), "EffectMismatch"),
        ("unadvertised-transitive-write", p.chain("missingForward"), "EffectMismatch"),
        ("private-region-call", p.borrowed_call(), None),
        ("explicit-output-and-halt", p.ports(), None),
    ]


def run(bootstrap_only=False, implementation_dir=None, selected=()):
    if not bootstrap_only:
        from native.semantic.api import compile_result
    rows = []
    stats = {}
    with tempfile.TemporaryDirectory(prefix="aura-w86-memory-") as work:
        suite = cases()
        unknown = set(selected) - {name for name, _, _ in suite}
        if unknown:
            raise ValueError("Unknown memory controls: " + ", ".join(sorted(unknown)))
        for name, packet, expected in suite:
            if selected and name not in selected:
                continue
            path = Path(work) / (name + ".cj1")
            path.write_bytes(cj1.encode(packet))
            source = load(path, mode="native", revision=packet["revisionID"])
            path.unlink()
            ref, reference_bytes = observe(lambda: semantic.compile_result(source))
            passed = ref.get("diagnostic", {}).get("code") == expected
            row = {"case": name, "expectedCode": expected, "revision": source.revision, "bootstrap": ref}
            if not bootstrap_only:
                # The differential oracle just ran. Guard every W2 producer while
                # exercising the actual W8.5-to-native normal entry point.
                with ExitStack() as guards:
                    for name_ in ("_candidate", "memory.analyze", "effects.describe"):
                        guards.enter_context(patch("w2.semantic." + name_, side_effect=AssertionError(name_)))
                    options = {"implementation_dir": implementation_dir} if implementation_dir else {}
                    native, output = observe(lambda: compile_result(source, mode="native", stats=stats, **options))
                row["native"] = native
                same_diagnostic = native.get("diagnostic") == ref.get("diagnostic")
                row["diagnosticsEqual"] = same_diagnostic
                passed = passed and same_diagnostic and native["status"] == ref["status"] and output == reference_bytes
            row["status"] = "Accepted" if passed else "Rejected"
            rows.append(row)
            print(name, row["status"], flush=True)
    return {"scope": "Bootstrap control" if bootstrap_only else "Native memory and effects", "image":stats.get("image"),
            "status": "Accepted" if all(item["status"] == "Accepted" for item in rows) else "Rejected",
            "cases": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bootstrap-only", action="store_true")
    parser.add_argument("--implementation-dir", type=Path)
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = run(args.bootstrap_only, args.implementation_dir, args.case)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    sys.exit(result["status"] != "Accepted")
