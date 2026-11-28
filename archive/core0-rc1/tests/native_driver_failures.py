"""W8.8 compiler-boundary failures and real CLI guard against Bootstrap producers."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.driver import toolchain
from native.driver.abi import STAGES
from native.driver.stages import Stages
from native.frontend.engine import CAPACITY
from w1.wire import cj1
from w2.tests import programs
from w5.publish import locations
from w5.support import sha


FORBIDDEN = (
    "native.cj1.provider._Route._python", "native.frontend.reference.reference",
    "w1.frontend.resolve", "w1.frontend.bind_bodies",
    "w2.semantic.compile_result", "w2.semantic._candidate", "w2.flow.analyze",
    "w2.effects.describe", "w2.memory.analyze", "w3.api.build", "w3.graph.build_function",
    "w3.dependencies.decorate", "w4.api.build", "w4.layout.allocate",
    "w4.select_x64.select_function", "w4.codegen.emit", "w5.driver.stages",
    "w5.driver.compile_into", "w5.driver.build", "w5.driver.open_project", "w5.driver.compile_result",
    "w5.driver.build_oir", "w5.driver.build_mir", "w5.driver.assembly",
)


def forbid_bootstrap():
    # Test-only sitecustomize installs this in the *real* CLI and bounded worker.
    guards = ExitStack()
    for name in FORBIDDEN:
        guards.enter_context(patch(name, side_effect=AssertionError("Bootstrap producer invoked: " + name)))
    marker = Path(os.environ["AURA_TEST_GUARD_DIR"]) / str(os.getpid())
    marker.touch()
    return guards


def guarded_build(directory, output):
    guards = directory / "guards"
    guards.mkdir()
    (guards / "sitecustomize.py").write_text(
        "from native_driver_failures import forbid_bootstrap\nactive = forbid_bootstrap()\n", encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(map(str, (guards, ROOT/"tests"))),
           "PYTHONDONTWRITEBYTECODE": "1", "AURA_TEST_GUARD_DIR": str(guards)}
    src = ROOT / "w5/examples/F-modules.cj1"
    result = subprocess.run(["sh", str(ROOT/"aura-core0"), "build", str(src), "--target", "linux-x64",
                             "--profile", "core0", "--compiler", "native", "--output", str(output)],
                            env=env, cwd=ROOT, capture_output=True, timeout=200)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert not result.stderr, result.stderr
    report = json.loads(result.stdout)
    worker_count = sum(p.name.isdigit() for p in guards.iterdir())
    assert report["status"] == "Accepted" and worker_count >= 2, (report, worker_count)
    manifest = json.loads(locations(output)[1].read_bytes())
    assert manifest["components"] == toolchain.component_versions()
    assert report["buildID"] == manifest["buildID"] == toolchain.build_id(manifest)
    return {"status": report["status"], "guardedProcesses": worker_count, "guardedProducers": list(FORBIDDEN),
            "stages": report["stages"], "artifactHash": sha(output.read_bytes()), "buildID": manifest["buildID"],
            "driverImage": manifest["components"]["images"]["driver"],
            "platformToolchainSHA256": manifest["components"]["platform"]["native/driver/toolchain.py"]}


def observe(name, src, output, broken_stage, code, status="Rejected", *, existing=False):
    from native.driver import cli
    args = cli.arguments(["build", str(src), "--compiler", "native", "--output", str(output)])
    result = cli.execute(args)
    stop = STAGES.index(broken_stage)
    expected = {s: "Accepted" if i < stop else status if i == stop else "Skipped" for i, s in enumerate(STAGES)}
    assert result["stages"] == expected and result["status"] == status, (name, result)
    assert result["lastAccepted"] == (STAGES[stop-1] if stop else None), (name, result)
    diagnostic, = result["diagnostics"]
    assert (diagnostic["stage"], diagnostic["code"]) == (broken_stage, code), (name, result)
    if not existing:
        assert all(not p.exists() for p in (output, *locations(output))), name
    return {"status": status, "lastAccepted": result["lastAccepted"], "stages": expected, "diagnostic": diagnostic}


def platform_faults(directory, src, previous):
    original_tool = toolchain.tool
    original_validate = toolchain.Toolchain.validate
    results = {}

    def bad_object(args, cwd):
        response = original_tool(args, cwd)
        if args[0] == "as" and args[-1] == "module.s":
            (cwd/"module.o").write_bytes(b"damaged ET_REL")
        return response

    def failed_link(args, cwd):
        if args[0] == "ld":
            args = [*args, "missing-test-input.o"]
        return original_tool(args, cwd)

    def bad_image(args, cwd):
        response = original_tool(args, cwd)
        if args[0] == "ld":
            (cwd/"image").write_bytes(b"damaged linked image")
        return response

    def changed_witness(instance):
        manifest = original_validate(instance)
        with (instance.work/"module.sir").open("ab") as stream:
            stream.write(b"\n")
        return manifest

    with patch.object(Stages, "assembly", return_value="invalid assembly\n"):
        results["beforeAs"] = observe("beforeAs", src, directory/"bad-asm", "assemble", "AssemblyIdentity")
    for case, injection, stage, expected in (
            ("damagedET_REL", bad_object, "assemble", "MachineELFHeader"),
            ("ldFailure", failed_link, "link", "ToolFailure"),
            ("damagedLinkedImage", bad_image, "elf", "ELFMagic")):
        with patch.object(toolchain, "tool", side_effect=injection):
            results[case] = observe(case, src, directory / case, stage, expected)
    with patch.object(toolchain.Toolchain, "validate", changed_witness):
        results["beforePublish"] = observe("beforePublish", src, directory/"bad-publish", "publish", "IntermediateMismatch")
        folder, manifest = locations(previous)
        files = [previous, manifest, *folder.iterdir()]
        def retained():
            return {str(path.relative_to(directory)): sha(path.read_bytes()) for path in files}
        before = retained()
        row = observe("replaceExisting", src, previous, "publish", "IntermediateMismatch", existing=True)
        assert before == retained()
        results["previousReleaseIntact"] = {**row, "unchangedFiles": len(before), "elfHash": before[previous.name]}
    return results


def run():
    with TemporaryDirectory(prefix="w88-failures-") as name:
        directory = Path(name)
        release = directory / "accepted"
        results = {"publicBuildWithGuards": guarded_build(directory, release)}
        source = directory / "source.cj1"
        source.write_bytes(b"{}")
        results["invalidPackage"] = observe("invalidPackage", source, directory/"empty", "frontend", "InvalidManifest")
        source.write_bytes(b" " * (CAPACITY + 1))
        results["overBudget"] = observe("overBudget", source, directory/"oversize", "frontend", "ResourceLimit", "Unknown")
        for typ in ("Bool", "U8"):
            fn = programs.linear("run", [], typ, [], programs.ret({"u8": 71}))
            source.write_bytes(cj1.encode(programs.one("driverFailure", [fn])))
            if typ == "Bool":
                results["wrongReturnType"] = observe("wrongReturnType", source, directory/"bad-type", "semantic", "TypeMismatch")
        results.update(platform_faults(directory, source, release))
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--refresh-guard", type=Path, metavar="PRIOR_FAILURE_RESULTS",
                        help="recheck the guarded public CLI after a platform adapter change")
    options = parser.parse_args()
    destination = options.output
    if options.refresh_guard:
        prior = json.loads(options.refresh_guard.read_bytes())
        assert prior["status"] == "Accepted"
        earlier = prior["checks"]["publicBuildWithGuards"]
        with TemporaryDirectory(prefix="w88-guard-") as name:
            folder = Path(name)
            current = guarded_build(folder, folder/"accepted")
        result = {"status": "Accepted", "scope": "guarded public CLI on final installed adapter identities",
                  "priorRun": {"file": options.refresh_guard.name, "sha256": sha(options.refresh_guard.read_bytes()),
                               "artifactHash": earlier["artifactHash"]},
                  "checks": {"publicBuildWithGuards": current}}
    else:
        result = {"status": "Accepted", "checks": run()}
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Accepted", *result["checks"])
