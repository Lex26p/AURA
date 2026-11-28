"""Run the bounded R2 language contracts via the same Linux CLI used by clients."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "fixtures/core1/cases.json"
BASE = "examples/lookup.cj1"
OLD = "archive/core0-rc1/native/stage2/examples/modules.cj1"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cli(*args):
    run = subprocess.run(["sh", ROOT / "aura", *args], capture_output=True, timeout=300)
    if run.stderr:
        raise RuntimeError(run.stderr.decode(errors="replace"))
    return run.returncode, json.loads(run.stdout)


def catalog_absence(directory):
    # Test the installation boundary without changing files of the installed compiler.
    import sys
    sys.path.insert(0, str(ROOT/"tools"))
    import core1_profile
    sandbox = directory/"installation"
    (sandbox/"catalog").mkdir(parents=True)
    for name in ("operations","results"):
        (sandbox/"catalog"/(name+".json")).write_bytes((ROOT/"catalog"/(name+".json")).read_bytes())
    with patch.object(core1_profile, "ROOT", sandbox):
        try:
            core1_profile.read_project(ROOT/BASE)
        except core1_profile.ProfileError as exc:
            return {"id":"absent-installed-types-catalog","observed":{"code":exc.code,"stage":exc.stage},
                    "pass":(exc.code,exc.stage,exc.last_accepted)==("CatalogUnavailable","profile",None)}
    return {"id":"absent-installed-types-catalog","observed":"Accepted","pass":False}


def source_for(case, directory):
    original = ROOT / case.get("source", BASE)
    if "set" not in case:
        return original
    model = json.loads(original.read_bytes())
    for path, value in case["set"].items():
        obj = model
        parts = path.split("/")
        for key in parts[:-1]:
            obj = obj[int(key)] if isinstance(obj, list) else obj[key]
        obj[int(parts[-1]) if isinstance(obj, list) else parts[-1]] = value
    result = directory / (case["id"] + ".cj1")
    result.write_text(json.dumps(model, separators=(",", ":"), sort_keys=True), encoding="utf-8")
    return result


def evaluate(case, directory, compiler):
    source = source_for(case, directory)
    image = directory / case["id"]
    rc, report = cli("build", source, "--output", image, "--compiler", compiler)
    manifest = Path(str(image) + ".manifest.json")
    ir = Path(str(image) + ".build")
    codes = [d["code"] for d in report["diagnostics"]]
    observed = {"status": report["status"], "stage": report["stage"], "lastAccepted": report["lastAccepted"],
                "diagnostics": codes, "compilerExit": rc, "published": report["published"],
                "elf": image.exists(), "manifest": manifest.exists(), "ir": ir.exists()}
    result = {"id": case["id"], "inputHash": sha(source.read_bytes()), "observed": observed}
    if "reject" in case:
        code, stage, last = case["reject"]
        result["pass"] = observed == {"status":"Rejected", "stage":stage, "lastAccepted":last,
            "diagnostics":[code], "compilerExit":1, "published":False, "elf":False, "manifest":False, "ir":False}
        return result
    ok = (rc == 0 and observed["status"] == "Accepted" and observed["stage"] == observed["lastAccepted"] == "publish"
          and not codes and all(observed[k] for k in ("published","elf","manifest","ir")))
    if ok:
        data = json.loads(manifest.read_bytes())
        machine = image.read_bytes()
        app = subprocess.run([image], capture_output=True, timeout=10)
        observed.update({"artifactHash":sha(machine), "buildID":data["buildID"], "stages":data["backend"]["stages"],
                         "programExit":app.returncode, "stdoutHex":app.stdout.hex(), "stderrHex":app.stderr.hex()})
        required = {"module.sir","carrier.cj1","backend.sir","module.oir","module.mir","module.s","elf-validation.json"}
        ok = (app.returncode == case["exit"] and app.stdout == app.stderr == b"" and machine[:4] == b"\x7fELF"
              and sha(machine) == report["artifactHash"] == data["artifactHash"]
              and data["buildID"] == report["buildID"] and required <= data["intermediates"].keys()
              and all(sha((ir/name).read_bytes()) == value for name,value in data["intermediates"].items())
              and all(stage == "Accepted" for stage in observed["stages"].values()))
    result["pass"] = ok
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=ROOT/"build/core1/compiler/core1c")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    compiler = args.compiler.absolute()
    if not compiler.is_file():
        parser.error("build a Core1 compiler first")
    records = []
    for relative, profile in ((OLD,"Core0"), (BASE,"Core1")):
        rc, info = cli("inspect", ROOT/relative)
        records.append({"id":"inspect-"+profile, "observed": info,
                        "pass": rc == 0 and info["status"] == "Accepted" and info["profile"] == profile})
    work = ROOT/"build/core1/contracts"
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        records.append(catalog_absence(Path(temp)))
        legacy = Path(temp)/"large-core0.cj1"
        legacy.write_bytes((ROOT/OLD).read_bytes() + b" " * (1024*1024))
        rc, info = cli("inspect", legacy)
        records.append({"id":"core0-reader-retains-original-budget","observed":info,
                        "pass":rc==0 and info.get("profile")=="Core0"})
        for case in json.loads(MATRIX.read_bytes()):
            records.append(evaluate(case, Path(temp), compiler))
        # Retry the missing-arm case at the actual location of an accepted build.
        image = Path(temp)/"lookup"
        if image.is_file():
            manifest = Path(str(image)+".manifest.json")
            before = (image.resolve(), sha(image.read_bytes()), sha(manifest.read_bytes()))
            rc, info = cli("build",ROOT/"fixtures/core1/missing-arm.cj1","--output",image,"--compiler",compiler)
            after = (image.resolve(), sha(image.read_bytes()), sha(manifest.read_bytes()))
            records.append({"id":"retain-accepted-on-failure","observed":{"code":info["diagnostics"][0]["code"],
                "published":info["published"],"sameRevision": before == after},
                "pass":rc == 1 and not info["published"] and before == after and info["diagnostics"][0]["code"]=="NonExhaustiveMatch"})
    summary = {"format":"AURA.Core1.ContractRun/1", "matrixHash":sha(MATRIX.read_bytes()),
               "compilerHash":sha(compiler.read_bytes()), "cases":records, "pass":all(r["pass"] for r in records)}
    output = json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(output, encoding="utf-8")
    for record in records:
        print(record["id"], "PASS" if record["pass"] else record["observed"], flush=True)
    return 0 if summary["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
