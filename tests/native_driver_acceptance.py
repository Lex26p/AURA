"""One W8.8 integration campaign on the public CLI, with four source programs and fresh workers."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from native_backend_projects import ROOT, c, checked, projects
from native.driver.abi import STAGES
from w5.publish import locations
from w5.support import sha


EXPECTED = {"F-modules": (109, ""), "chain": (71, "4700"), "traversal": (22, ""), "checkedBranch": (46, "")}


def arithmetic():
    # Both branches of addTen execute: 250+10 overflows and returns 13; 13+10 yields 23.
    run = c.linear("run", [], "U8", [
        c.call("overflowed", "addTen", {"u8": 250}),
        c.call("sum", "addTen", c.v("overflowed")),
        c.call("product", "twice", c.v("sum"))], c.ret(c.v("product")))
    return c.one("checkedBranch", [checked("addTen", "U8", "u8.add.checked", 10, 13),
                                   checked("twice", "U8", "u8.mul.checked", 2, 0), run])


def command(*args):
    return subprocess.run(["sh", str(ROOT / "aura-core0"), *map(str, args)], cwd=ROOT,
                          capture_output=True, timeout=240)


def check_cli(*args):
    started = perf_counter()
    result = command(*args)
    wall_ms = round(1000 * (perf_counter() - started), 3)
    if result.returncode:
        raise AssertionError((args, result.returncode, result.stdout.decode(errors="replace"),
                              result.stderr.decode(errors="replace")))
    report = json.loads(result.stdout)
    assert report["status"] == "Accepted", report
    return report, wall_ms


def build(source, mode, output, *flags):
    return check_cli("build", source, "--compiler", mode, "--target", "linux-x64", "--profile", "core0",
                     "--output", output, *flags)


def observe(project, output):
    expected_code, expected_bytes = EXPECTED[project]
    result = subprocess.run([str(output)], capture_output=True, timeout=5)
    assert (result.returncode, result.stdout.hex(), result.stderr) == (expected_code, expected_bytes, b""), result
    return {"exitCode": result.returncode, "stdoutHex": result.stdout.hex(), "stderrHex": result.stderr.hex()}


def compare_case(name, source, work, cache):
    flags = ["--cache", cache] if name == "checkedBranch" else []
    output = work / ("compare-" + name)
    result, wall = build(source, "compare", output, *flags)
    assert result["mode"] == "compare" and result["native"]["lastAccepted"] == "publish"
    assert result["native"]["stages"] == dict.fromkeys(STAGES, "Accepted")
    assert result["bootstrap"]["status"] == "Accepted" and result["native"]["reused"] == []
    manifest = json.loads(locations(output)[1].read_bytes())
    package = json.loads(source.read_bytes())
    for field, value in (("project", package["project"]["id"]), ("revision", package["revisionID"]),
                         ("root", package["revision"]["root"])):
        assert all(side[field] == value for side in (result, result["native"], result["bootstrap"], manifest))
    assert manifest["artifactHash"] == result["artifactHash"] == sha(output.read_bytes())
    assert manifest["buildID"] == result["buildID"] and manifest["validationID"] == result["validationID"]
    assert manifest["stageResults"] == dict.fromkeys(STAGES[:-1], "Accepted")
    rows = result["artifacts"]
    assert set(rows) == {"sir", "oir", "mir", "assembly", "module.o", "elf", *manifest["objectOrder"]}
    assert all(row["classification"] == "identical" or
               (key in ("elf", "start.o") and row["classification"] == "build-id-symbol-only")
               for key, row in rows.items())
    actual = observe(name, output)
    assert result["observed"]["native"] == result["observed"]["bootstrap"]
    assert all(result["observed"]["native"][k] == val for k, val in actual.items())
    assert sorted(v[1] for v in manifest["units"].values()) == sorted(m["id"] for m in package["modules"])
    return {**{k: result[k] for k in ("project", "revision", "root", "sourceHash", "buildID", "validationID",
                                       "artifactHash", "artifacts", "observed", "status")},
            "elfBytes": output.stat().st_size, "directELF": actual,
            "stageResults": result["native"]["stages"], "moduleUnits": manifest["units"],
            "cliWallMs": wall, "compilerImages": manifest["components"]["images"]}


def publication_cli(source, output, expected):
    run = command("run", output, "--build-id", expected["buildID"], "--revision", expected["revision"])
    assert (run.returncode, run.stdout, run.stderr) == (EXPECTED["F-modules"][0], b"", b""), run
    inspect, _ = check_cli("inspect", output)
    validate, _ = check_cli("validate", source, "--compiler", "native", "--output", output)
    verify, _ = check_cli("verify-build", locations(output)[1], "--build-id", expected["buildID"])
    assert inspect["sha256"] == validate["artifactHash"] == verify["artifactHash"] == expected["artifactHash"]
    assert validate["validationID"] == verify["validationID"] == expected["validationID"]
    return {"run": {"exitCode": run.returncode, "stdoutHex": run.stdout.hex(), "stderrHex": run.stderr.hex()},
            "inspect": {"status": inspect["status"], "elfHash": inspect["sha256"]},
            "validate": validate, "verifyBuild": verify}


def reuse(cache, source, work, cold):
    records = list(cache.glob("*.json"))
    assert len(records) == 1
    warm, _ = build(source, "native", work / "reused", "--cache", cache)
    assert warm["reused"] == ["oir"] and warm["artifactHash"] == cold["artifactHash"]
    assert warm["buildID"] == cold["buildID"] and warm["validationID"] == cold["validationID"]
    return {"status": warm["status"], "cachedKey": json.loads(records[0].read_bytes())["key"],
            "reused": warm["reused"], "buildID": warm["buildID"], "elf": warm["artifactHash"]}


def benchmark(source, work):
    rows = {}
    for mode in ("bootstrap", "native"):
        output = work / ("timing-" + mode)
        result, wall = build(source, mode, output)
        rows[mode] = {**result["metrics"], "cliWallMs": wall, "buildID": result["buildID"],
                      "elf": result["artifactHash"], "observed": observe("F-modules", output)}
        assert result["metrics"]["elfBytes"] == output.stat().st_size
        assert result["metrics"]["peakCompilerKiB"] > 0 and result["metrics"]["totalMs"] > 0
    return rows


def write(path, evidence):
    path.write_text(json.dumps(evidence, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--measure-only", action="store_true", help="measure both producers in separate fresh workers")
    parser.add_argument("--measurements", type=Path, help="use a completed timing run with identical producer artifacts")
    args = parser.parse_args()
    work = args.work.resolve()
    sources = projects(work / "inputs")
    sources["checkedBranch"] = work / "inputs" / "checked-branch.cj1"
    sources["checkedBranch"].write_bytes(c.cj1.encode(arithmetic()))
    if args.measure_only:
        write(args.evidence, benchmark(sources["F-modules"], work))
        print("F-modules timings recorded", flush=True)
        return
    evidence = {"target": platform.platform(), "python": platform.python_version(), "projects": {}}
    with TemporaryDirectory(prefix="aura-w8.8-cache-") as folder:
        cache = Path(folder)
        for name, source in sources.items():
            case = compare_case(name, source, work, cache)
            evidence["projects"][name] = case
            write(work / (name + ".json"), case)
            print(name, "Compare", case["status"], case["artifactHash"], flush=True)
        evidence["cache"] = reuse(cache, sources["checkedBranch"], work, evidence["projects"]["checkedBranch"])
    evidence["cli"] = publication_cli(sources["F-modules"], work / "compare-F-modules", evidence["projects"]["F-modules"])
    evidence["performance"] = (json.loads(args.measurements.read_bytes()) if args.measurements
                               else benchmark(sources["F-modules"], work))
    accepted = evidence["projects"]["F-modules"]["artifacts"]["elf"]
    assert all(evidence["performance"][mode]["elf"] == accepted[mode] for mode in ("bootstrap", "native"))
    evidence["status"] = "Accepted"
    write(args.evidence, evidence)
    print("W8.8 integration Accepted", flush=True)


if __name__ == "__main__":
    main()
