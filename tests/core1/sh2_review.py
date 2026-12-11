"""Independently exercise the public SH2 PMM build, owner admission and publication."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "examples/physical-memory/project.cj1"
R11 = ROOT / "evidence/core1/r11-build-manifest.json"
POLICY = ROOT / "manifests/sh2-admission.json"
PRODUCTS = ROOT / "evidence/self-hosting/sh2-products.json"
DOMAIN = b"aura:core1-program:build:1\0"
ENV = {"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin",
       "PYTHONHASHSEED": "11", "PYTHONDONTWRITEBYTECODE": "1"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(raw):
    return "sha256:" + sha256(raw).hexdigest()


def cli(*args, accepted=True):
    process = subprocess.run(["sh", ROOT / "aura", *args], cwd=ROOT, capture_output=True, timeout=600, env=ENV)
    assert process.returncode == (0 if accepted else 1) and not process.stderr, (
        process.returncode, process.stderr.decode(), process.stdout.decode()[:2000])
    report = json.loads(process.stdout)
    assert report["status"] == ("Accepted" if accepted else "Rejected"), report
    return report


def modified_claim(original, candidate):
    image = bytearray(original.read_bytes())
    image[-1] ^= 1
    candidate.write_bytes(image)
    candidate.chmod(0o755)
    manifest = json.loads(Path(str(original) + ".manifest.json").read_bytes())
    original_id = manifest.pop("buildID")
    assert digest(DOMAIN + canonical(manifest)) == original_id
    manifest["artifactHash"] = digest(image)
    manifest["buildID"] = digest(DOMAIN + canonical(manifest))
    assert manifest["buildID"] != original_id
    manifest_bytes = canonical(manifest)
    Path(str(candidate) + ".manifest.json").write_bytes(manifest_bytes)
    claim = json.loads(Path(str(original) + ".sh2.json").read_bytes())
    claim.update(buildID=manifest["buildID"], elfHash=manifest["artifactHash"], manifestHash=digest(manifest_bytes))
    claim["verifier"]["result"].update(buildID=claim["buildID"], artifactHash=claim["elfHash"])
    Path(str(candidate) + ".sh2.json").write_bytes(canonical(claim) + b"\n")
    return {key: claim[key] for key in ("buildID", "elfHash", "manifestHash")}


def published_state(image):
    store = Path(str(image) + ".artifacts")
    revision = store / "current"
    # Include every published intermediate, plus both the current target and the inventory of revisions.
    bundle = {path.relative_to(revision).as_posix(): digest(path.read_bytes())
              for path in sorted(revision.rglob("*")) if path.is_file()}
    return {"current": os.readlink(revision), "storeEntries": sorted(i.name for i in store.iterdir()),
            "publishedLinks": {p.name: os.readlink(p) for p in (image, Path(str(image) + ".manifest.json"),
                                                                Path(str(image) + ".build"))},
            "bundleHash": digest(canonical(bundle)), "files": len(bundle), "elfHash": bundle["image"]}


def run_archived_input(image):
    expected = json.loads(R11.read_bytes())["archivedRun"]
    def pack(words):
        return struct.pack(f"<{len(words)}Q", *words)
    request = pack(expected["inputWords"])
    reply = b"".join(pack(row) for row in expected["replies"])
    run = subprocess.run([image], input=request, capture_output=True, cwd="/", env={}, timeout=45)
    assert run.returncode == expected["exit"] == 0 and not run.stderr and run.stdout == reply
    return {"oracle": R11.relative_to(ROOT).as_posix() + "#archivedRun",
            "inputHash": digest(request), "outputHash": digest(run.stdout), "exit": run.returncode}


def review(component, expected_id, pin_source):
    owner = json.loads(POLICY.read_bytes())
    with TemporaryDirectory(prefix="sh2-independent-review-") as directory:
        work = Path(directory)
        published = work / "pmm"
        def build(image, admitted, *, accepted=True):
            return cli("build", SOURCE, "--output", image, "--sh2-component", admitted, accepted=accepted)
        accepted = build(published, component)
        assert accepted["buildID"] == expected_id and accepted["published"], (accepted["buildID"], expected_id)
        wire_file = Path(str(published) + ".build") / "sh2-module.json"
        stored = json.loads(wire_file.read_bytes())
        assert stored["authority"]["buildID"] == owner["buildID"]
        wire = stored["wire"]
        module = SOURCE.with_name("map.cj1").read_bytes()
        assert wire["rawHash"] == digest(module) and wire["rawBytes"] == len(module)
        assert {d["qualified"] for d in wire["observation"]["declarations"]} >= {
            "memoryMap.MapWindow", "memoryMap.mapCode"}
        def verify():
            return cli("verify", published, "--source", SOURCE, "--build-id", expected_id)
        before = published_state(published)
        checked = verify()
        assert checked["buildID"] == expected_id and checked["artifactHash"] == before["elfHash"]
        first_run = run_archived_input(published)
        candidate = work / "other"
        claim = modified_claim(component, candidate)
        refused = build(published, candidate, accepted=False)
        diagnostic, = refused["diagnostics"]
        assert not refused["published"] and diagnostic["code"] == "ComponentAdmission", refused
        assert diagnostic["sh2Invocation"] == "not-started", refused
        malformed = work / "malformed.cj1"
        malformed.write_bytes(b'{"project":')
        early = cli("build", malformed, "--output", published, "--sh2-component", component, accepted=False)
        early_error, = early["diagnostics"]
        assert not early["published"] and early_error["code"] == "InvalidCJ1", early
        assert early_error["sh2Invocation"] == "not-started", early
        after = published_state(published)
        assert before == after, (before, after)
        assert verify() == checked
        assert run_archived_input(published) == first_run
        return {"format": "AURA.SH2.IndependentReview/1", "status": "Accepted",
                "reviewed": ["controlled public driver", "owner admission", "atomic publication", "standalone verifier"],
                "findings": [
                    {"area": "controlled driver diagnostics",
                     "defect": "an envelope or admission refusal before process creation lacked the invocation phase",
                     "resolution": "one public driver boundary records the observed phase",
                     "regression": ["earlyFrontendRefusal", "refusal"]},
                    {"area": "R17 object reuse",
                     "defect": "a previous controlled bundle was verified under the new owner's identity before cache exclusion",
                     "resolution": "skip incompatible object cache before verifying it for reuse",
                     "regression": "T8"}
                ],
                "source": SOURCE.relative_to(ROOT).as_posix(), "pinSource": pin_source, "environment": ENV,
                "commands": [{"argv": "sh aura build $SOURCE --output $PMM --sh2-component $COMPONENT", "exit": 0},
                             {"argv": "sh aura verify $PMM --source $SOURCE --build-id $EXPECTED_ID", "exit": 0},
                             {"argv": "$PMM < R11.archivedRun", "exit": 0},
                             {"argv": "sh aura build $SOURCE --output $PMM --sh2-component $CHANGED", "exit": 1},
                             {"argv": "sh aura build $MALFORMED --output $PMM --sh2-component $COMPONENT", "exit": 1},
                             {"argv": "sh aura verify $PMM --source $SOURCE --build-id $EXPECTED_ID", "exit": 0},
                             {"argv": "$PMM < R11.archivedRun", "exit": 0}],
                "expectedProductBuildID": expected_id, "ownerComponentBuildID": owner["buildID"],
                "accepted": {"buildID": accepted["buildID"], "elfHash": accepted["artifactHash"],
                             "stage": accepted["stage"], "receiptHash": digest(wire_file.read_bytes()),
                             "moduleBytes": wire["rawBytes"], "moduleHash": wire["rawHash"]},
                "changedParticipant": claim, "refusal": {"published": refused["published"], "diagnostic": diagnostic},
                "earlyFrontendRefusal": early_error,
                "publicationBefore": before, "publicationAfter": after, "verificationBeforeAndAfter": checked,
                "executionBeforeAndAfter": first_run}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--product-build-id", help="expected controlled PMM BuildID from the release owner")
    args = parser.parse_args()
    if args.product_build_id is None:
        expected = json.loads(PRODUCTS.read_bytes())["controlled"]["buildID"]
        origin = f"{PRODUCTS.relative_to(ROOT).as_posix()}#controlled.buildID"
    else:
        expected, origin = args.product_build_id, "explicit owner pin"
    # Admission takes the owner's published name with its descriptor sidecars.
    result = review(args.component.absolute(), expected, origin)
    args.output.write_bytes(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False).encode() + b"\n")
    print(result["status"], result["expectedProductBuildID"])
