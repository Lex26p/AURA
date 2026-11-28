"""Focused native boundary tests. Run with python3 -B tests/native_driver_handoffs.py."""
from contextlib import ExitStack
from dataclasses import replace
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.driver.stages import Stages, normalize_error
from native.frontend.capture import select
from native.frontend.engine import CAPACITY
from w1.wire import Failure, cj1
from w2.tests import programs
from w3.wire import oir_hash
from w5.support import Fault


def must_refuse(stage, code, action, front=None):
    try:
        action()
    except (Failure, Fault) as exc:
        status, diagnostic = normalize_error(exc, stage, front)
        assert status == "Rejected", (stage, diagnostic, status)
        assert diagnostic["code"] == code, (stage, code, diagnostic)
        assert diagnostic["stage"] == stage
        if front:
            assert diagnostic["project"] == front.project and diagnostic["revision"] == front.revision
        return diagnostic
    raise AssertionError(f"{stage} accepted the wrong handoff")


def run():
    raw = (ROOT / "w5/examples/F-modules.cj1").read_bytes()
    rows = {}
    with TemporaryDirectory() as directory, ExitStack() as guards:
        # Block reference producers, including their W5 aliases; imports for common
        # wire types, encoding, hashing and the public validators remain available.
        for name in ("w1.frontend.resolve", "w1.frontend.bind_bodies", "w2.semantic.compile_result",
                     "w3.api.build", "w3.graph.build_function", "w4.api.build", "w4.layout.allocate",
                     "w4.select_x64.select_function", "w4.codegen.emit", "w5.driver.open_project",
                     "w5.driver.compile_result", "w5.driver.build_oir", "w5.driver.build_mir",
                     "w5.driver.assembly", "native.frontend.reference.reference"):
            guards.enter_context(patch(name, side_effect=AssertionError("Bootstrap called " + name)))
        path = Path(directory) / "source.cj1"
        path.write_bytes(raw)
        with select(path) as selected, Stages(selected) as stages:
            path.write_bytes(b"{}")
            front = stages.frontend()
            assert front.revision == json.loads(raw)["revisionID"]
            rows["pinnedAfterReplacement"] = front.revision
            rows["semanticBoundary"] = must_refuse(
                "semantic", "SnapshotMismatch", lambda: stages.semantic(replace(front)), front)
            sir = stages.semantic(front)
            rows["oirBoundary"] = must_refuse(
                "oir", "SnapshotMismatch", lambda: stages.oir(replace(sir)), front)
            built = stages.oir(sir)
            rows["mirBoundary"] = must_refuse(
                "mir", "SnapshotMismatch", lambda: stages.mir(replace(built)), front)
            stale = built.model()
            stale["root"] = "sha256:" + "0"*64
            stale["oirHash"] = oir_hash(stale)
            rows["cacheWrongSnapshot"] = must_refuse(
                "oir", "SnapshotMismatch", lambda: stages.reuse_oir(sir, cj1.wire(stale)), front)
            rows["cacheWireIntegrity"] = must_refuse(
                "oir", "Integrity", lambda: stages.reuse_oir(sir, built.export_result()+b" "), front)
            with patch("native.backend.api.Backend.oir", side_effect=AssertionError("OIR regenerated")):
                restored = stages.reuse_oir(sir, built.export_result())
            assert restored.export_result() is built.export_result()
            rows["revalidatedOIR"] = restored.oir_hash
            mir = stages.mir(restored)
            rows["assemblyBoundary"] = must_refuse(
                "assembly", "SnapshotMismatch", lambda: stages.assembly(replace(mir)), front)
            assembly = stages.assembly(mir)
            assert ".text\n" in assembly and all(name in stages.versions for name in
                                                  ("frontend", "semantic", "oir", "mir", "backend", "integer"))
            rows["images"] = stages.versions
        with select(path) as selected, Stages(selected) as stages:
            try:
                stages.frontend()
            except Failure as exc:
                status, diagnostic = normalize_error(exc, "frontend")
                assert status == "Rejected" and diagnostic["componentStage"]
                rows["invalidFrontend"] = diagnostic
            else:
                raise AssertionError("invalid frontend selection accepted")
        fn = programs.linear("run", [], "Bool", [], programs.ret({"u8": 1}))
        path.write_bytes(cj1.encode(programs.one("typeMismatch", [fn])))
        with select(path) as selected, Stages(selected) as stages:
            front = stages.frontend()
            diagnostic = must_refuse("semantic", "TypeMismatch", lambda: stages.semantic(front), front)
            assert (diagnostic["module"], diagnostic["definition"], diagnostic["node"]) == ("app", "run", "done")
            rows["invalidSemantic"] = diagnostic
        path.write_bytes(b" " * (CAPACITY + 1))
        with select(path) as selected, Stages(selected) as stages:
            try:
                stages.frontend()
            except Failure as exc:
                status, diagnostic = normalize_error(exc, "frontend")
                assert (status, diagnostic["code"], diagnostic["componentCode"]) == (
                    "Unknown", "ResourceLimit", "ResourceLimitExceeded")
                assert diagnostic["actual"] == CAPACITY + 1
                rows["resourceDiagnostic"] = diagnostic
            else:
                raise AssertionError("oversized frontend input accepted")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    output = parser.parse_args().output
    result = {"status": "Accepted", "checks": run()}
    body = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(body, encoding="utf-8")
        print("Accepted", *result["checks"])
    else:
        print(body, end="")
