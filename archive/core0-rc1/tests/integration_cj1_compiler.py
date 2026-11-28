"""Exercise the public command, executable and independent RC1 validator for each selection."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "w5/examples/F-modules.cj1"
EXPECTED = "sha256:66b577962cb9d3cc8ccd3df56796786c5fb4f2dc272fc30b15d269bd268f0625"


def check(condition, message):
    if not condition:
        raise ValueError(message)


def run_mode(mode, work):
    elf = work / "program"
    log = work / "compare.jsonl"
    switches = [] if mode == "default" else ["--cj1-implementation", mode]
    if mode == "compare":
        switches.extend(["--cj1-log", str(log)])
    reports = {}
    for command in ("build", "validate"):
        argv = ["sh", "./aura-core0", command, SOURCE, "--output", str(elf), *switches]
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=205)
        check(result.returncode == 0, (mode, command, result.stdout[-3000:], result.stderr[-1000:]))
        report = json.loads(result.stdout)
        check(report["status"] == "Accepted" and report["artifactHash"] == EXPECTED
              and not report["diagnostics"], (mode, command, report))
        check(report["observed"]["exitCode"] == 109, "W6 observation")
        check(all(v == "Accepted" for v in report["stages"].values()), report["stages"])
        if mode == "native":
            qualification = json.loads(Path(str(elf) + ".w7.json").read_bytes())
            check(qualification["validationID"] == report["validationID"], "published W7 receipt")
            report["qualification"] = qualification
        if mode == "default":
            check("cj1Provider" not in report, "default RC1 response schema changed")
        else:
            route = report["cj1Provider"]
            n = route["tokens"]
            check(route["mode"] == mode and route["configVersion"] == 1, route)
            check(route["pythonCalls"] == (0 if mode == "native" else n), route)
            check(route["nativeProcesses"] == (0 if mode == "bootstrap" else n), route)
            check(route["mismatches"] == 0 and route["matches"] == (n if mode == "compare" else 0), route)
            if command == "build":
                check(n > 0, "public build never called the selected component")
            if "comparisonLog" in route:
                route["comparisonLog"] = log.name
        reports[command] = report
    image = "sha256:" + hashlib.sha256(elf.read_bytes()).hexdigest()
    direct = subprocess.run([elf], cwd=work, capture_output=True, timeout=5)
    check((image, direct.returncode, direct.stdout, direct.stderr) == (EXPECTED, 109, b"", b""), mode)
    rows = [json.loads(line) for line in log.read_bytes().splitlines()] if log.exists() else []
    if mode == "compare":
        check(len(rows) == sum(r["cj1Provider"]["tokens"] for r in reports.values()), "lost comparisons")
        check(all(r["MatchStatus"] == "Match" and r["WireResponse"] == r["ExpectedWireResponse"]
                  and r["ExitCode"] == 0 for r in rows), "CLI comparison bytes")
    return {"commands": reports, "elf": image, "exitCode": direct.returncode,
            "stdoutHex": direct.stdout.hex(), "stderrHex": direct.stderr.hex(), "comparisonRows": len(rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    modes = {}
    for mode in ("default", "bootstrap", "native", "compare"):
        with tempfile.TemporaryDirectory(prefix="aura-w84-core0-") as work:
            modes[mode] = run_mode(mode, Path(work))
        print(mode, "F-modules build + validate + run Accepted", flush=True)
    for command in ("build", "validate"):
        stable = ("status", "revision", "buildID", "artifactHash", "stages", "observed", "diagnostics")
        for key in stable:
            check(all(row["commands"][command][key] == modes["default"]["commands"][command][key]
                      for row in modes.values()), (command, key))
    payload = {"status": "Accepted", "fixture": SOURCE, "modes": modes}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes((json.dumps(payload, indent=2) + "\n").encode())


if __name__ == "__main__":
    main()
