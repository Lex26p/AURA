"""Repeat W8.3 with its signed registry, or reconcile fresh W0/W8.2/W8.3 runs."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch

import check_migration as migration
from cj1_validation_identity import entry, sha

ROOT = migration.ROOT
PARENT = "c40a75c02f070e4c0fded856defb598085614eae"
REGISTRY = "manifests/migration.json"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def read(path):
    return json.loads(path.read_bytes())


@contextmanager
def prior_registry():
    """The W8.3 verifier explicitly requires its entire historical registry byte-for-byte."""
    path = ROOT / REGISTRY
    prior = git("show", PARENT + ":" + REGISTRY)
    original = Path.read_bytes
    with patch.object(Path, "read_bytes", lambda p: prior if p == path else original(p)):
        yield


def repeat(suite, args):
    names = {"verify": "validate_differential_cj1.py", "campaign": "differential_cj1.py"}
    file = ROOT / "tests" / names[suite]
    sys.argv = [str(file), *(["verify"] if suite == "verify" else []), *args]
    with prior_registry():
        runpy.run_path(str(file), run_name="__main__")


def historical_sources():
    tracked = git("ls-tree", "-r", "-z", PARENT, "--", "tests", "evidence/bootstrap", "native/cj1",
                  "fixtures/migration", "tools/restore_rc1.py", "docs", "W8.1_ACCEPTANCE.md", "aura-core0")
    import hashlib
    unchanged = 0
    launcher = {}
    checkout_eol = []
    for item in filter(None, tracked.split(b"\0")):
        meta, name = item.split(b"\t", 1)
        path = name.decode()
        current = (ROOT / path).read_bytes()
        oid = hashlib.sha1(b"blob " + str(len(current)).encode() + b"\0" + current).hexdigest()
        if path == "aura-core0":
            launcher = {"path": path, "oldSHA256": sha(git("show", PARENT + ":" + path)), "newSHA256": sha(current)}
        elif path == "docs/bootstrap-ir.md" and oid != meta.split()[-1].decode():
            # Existing Windows checkout has mixed EOL in this prose file. Keep both raw hashes.
            original = git("show", PARENT + ":" + path)
            migration.require(current.replace(b"\r\n", b"\n") == original and
                              git("hash-object", "--path", path, path).strip() == meta.split()[-1], path)
            checkout_eol.append({"path": path, "gitSHA256": sha(original), "checkoutSHA256": sha(current),
                                 "crlfLines": current.count(b"\r\n")})
        else:
            migration.require(oid == meta.split()[-1].decode(), path)
            unchanged += 1
    migration.require(launcher and launcher["oldSHA256"] != launcher["newSHA256"], "integration launcher")
    return {"unchangedGitBlobs": unchanged, "checkoutLineEndings": checkout_eol, "changedLauncher": launcher}


def collect(args):
    w0, w82 = read(args.w0), read(args.w82)
    fresh = read(args.campaign / "campaign.json")
    old = read(ROOT / "evidence/bootstrap/w8.3/campaign.json")
    migration.require(w0["technicalVerdict"] == "Accepted" and w0["externalPinMatched"]
                      and all(x["status"] == "Accepted" for x in w0["checks"].values()), "W0")
    migration.require(w82["status"] == "Accepted" and w82["workerHash"] == old["component"]["ELFHash"],
                      "W8.2 fresh worker suite")
    migration.require(fresh["status"] == "Accepted" and fresh["total"] == 1000160 and fresh["mismatches"] == 0,
                      "incomplete W8.3 repeat")
    for key in ("seed", "component", "files", "countsByInputClass", "countsByOracleResult", "countsByOracleCause"):
        migration.require(fresh[key] == old[key], ("different W8.3 repeat", key))
    for name, fingerprint in fresh["files"].items():
        migration.require(sha((args.campaign / name).read_bytes()) == fingerprint, name)
    before = json.loads(git("show", PARENT + ":" + REGISTRY))
    return {
        "status": "Accepted", "previousCommit": PARENT,
        "rawReports": {"w0.json": sha(args.w0.read_bytes()), "w82-suite.json": sha(args.w82.read_bytes())},
        "W0": {"trustedBaseline": w0["baseline"], "checks": list(w0["checks"]), "criteria": w0["criteria"]},
        "W8.2": {"status": w82["status"], "workerHash": w82["workerHash"], "cases": len(w82["numeric"]),
                 "suiteHash": w82["suiteHash"], "buildValidationID": w82["buildValidationID"]},
        "W8.3": {k: fresh[k] for k in ("total", "generatedCompleted", "fixedCompleted", "mismatches", "files",
                                        "countsByOracleResult", "elapsedSeconds", "seed", "jobs")},
        "W8.3ValidationID": entry(before)["ValidationID"],
        "history": historical_sources(), "rc1ReleaseFiles": migration.verify_baseline(before),
        "gitRecovery": migration.verify_git_recovery(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("campaign", "verify"):
        commands.add_parser(name)
    summary = commands.add_parser("collect")
    for name in ("w0", "w82", "campaign", "output"):
        summary.add_argument("--" + name, type=Path, required=True)
    args, extra = parser.parse_known_args()
    if args.command == "collect":
        if extra:
            parser.error(str(extra))
        result = collect(args)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes((json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
        print("Current checkout, archived release and repeated campaigns Accepted")
    else:
        repeat(args.command, extra)
