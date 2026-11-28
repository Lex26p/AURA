"""Compare two independent temporary Core0 builds with the shipped worker and repeat real calls."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def inspect(directory):
    def digest(name):
        return "sha256:" + hashlib.sha256((directory / name).read_bytes()).hexdigest()

    m = json.loads((directory / "hosted.manifest.json").read_bytes())
    q = json.loads((directory / "qualification.json").read_bytes())
    obj = next(unit + ".o" for unit, module in m["units"].items() if module == ["cj1UIntToken", "token"])
    hashes = {name:digest(name) for name in (
        "hosted", "hosted.manifest.json", "token.o", "worker-host.o", "linux-io.o", "worker.map", "worker", "link-proof.json")}
    if (q["status"], q["buildID"], q["worker"], q["tokenObject"], m["objects"][obj]) != (
            "Accepted", m["buildID"], hashes["worker"], hashes["token.o"], hashes["token.o"]):
        raise ValueError("build identities: " + str(directory))
    frames = [
        ("4138525101010a0034323934393637323935", "4138525301010000ffffffff", 0),
        ("4138525101010a0034323934393637323936", "413852530101010000000000", 0),
        ("41385251", "", 64),
    ]
    observations = []
    for request, expected, status in frames:
        r = subprocess.run([str(directory / "worker")], cwd=directory, input=bytes.fromhex(request),
                           capture_output=True, timeout=5)
        if (r.stdout.hex(), r.stderr, r.returncode) != (expected, b"", status):
            raise ValueError("native observation differs: " + request)
        observations.append({"request":request, "stdout":r.stdout.hex(), "stderr":r.stderr.hex(), "exit":r.returncode})
    return {"snapshotRoot":m["root"], "sourceRevision":m["revision"], "buildID":m["buildID"],
            "SIR":m["sirHash"], "OIR":m["oirHash"], "MIR":m["mirHash"], "files":hashes,
            "observations":observations, "validationID":q["validationID"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    locations = [args.first.resolve(), args.second.resolve(), ROOT/"evidence/bootstrap/w8.2"]
    if len(set(locations)) != 3 or (locations[0]/"hosted").samefile(locations[1]/"hosted"):
        raise ValueError("independent build directories required")
    results = [inspect(directory) for directory in locations]
    common = {k:v for k,v in results[0].items() if k != "validationID"}
    for r in results[1:]:
        if any(r[k] != v for k, v in common.items()):
            raise ValueError("independent builds or observations differ")
    body = {"status":"Accepted", "scope":"two fresh RC1 builds and the published W8.2 component",
            "builds":[{"name":directory.name, **r} for directory,r in zip(locations,results,strict=True)]}
    args.output.write_text(json.dumps(body, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"status":body["status"], "builds":len(results), "worker":common["files"]["worker"]}))


if __name__ == "__main__":
    main()
