"""SH2 T8 through the public structural interface. Run on Linux after provisioning P0."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "examples/physical-memory/project.cj1"


def load(path):
    return json.loads(path.read_bytes())


def sha(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def rotated_policy(work, component, product, build_id, current_id):
    """Isolate a second owner rule and show that old objects do not reach its verifier."""
    sys.path.insert(0, str(ROOT / "native/core1-compiler"))
    import ai_object_worker
    import sh2_admission
    from cli import DEFAULT
    from publication import canonical

    fixture = work / "owner-rotation"
    fixture.mkdir()
    executable = fixture / "program"
    owner = fixture / "owner.json"
    rule = load(sh2_admission.POLICY)
    rule["qualificationEpoch"] = 2
    owner.write_bytes(canonical(rule) + b"\n")
    shutil.copyfile(owner, str(executable) + ".sh2.json")
    shutil.copyfile(str(component) + ".manifest.json", str(executable) + ".manifest.json")
    shutil.copyfile(component, executable)
    with patch.object(sh2_admission, "POLICY", owner), sh2_admission.admitted_component(executable) as (_, authority):
        next_id = authority["admissionID"]
        assert current_id != next_id
        with patch.object(ai_object_worker, "verify_ir", side_effect=AssertionError("old cache reached new verifier")) as verifier:
            cache = ai_object_worker.ObjectReuse(product, build_id, DEFAULT, None, next_id)
            verifier.assert_not_called()
        assert not cache.pins and not cache.reused
    return {"from": current_id, "toPrivateFixture": next_id, "sameComponentELF": sha(executable),
            "previousProductBuildID": build_id, "reused": cache.reused, "pins": cache.pins,
            "verifierCallsOnPreviousProduct": verifier.call_count}


class Qualification:
    def __init__(self, work, component):
        self.store = work / "workspace"
        self.component = component
        self.events = []

    def call(self, action, component, *, rejected=False, **fields):
        request = {"action": action, **fields}
        env = {**os.environ, "LC_ALL": "C", "PYTHONHASHSEED": "11"}
        env.pop("AURA_SH2_COMPONENT", None)
        if component is not None:
            env["AURA_SH2_COMPONENT"] = str(component)
        proc = subprocess.run(["sh", ROOT / "aura-ai", "--workspace", self.store], input=json.dumps(request).encode(),
                              capture_output=True, timeout=600, env=env, cwd=ROOT)
        assert not proc.stderr, (request, proc.stderr[-2500:])
        reply = json.loads(proc.stdout)
        assert proc.returncode == int(rejected) and reply["status"] == ("Rejected" if rejected else "Accepted"), (action, reply)
        mode = "OFF" if component is None else "ON" if component == self.component else "tampered"
        self.events.append({"request": request, "component": mode, "exit": proc.returncode, "status": reply["status"],
                            "revision": reply["revision"], **({"response": reply} if rejected else {})})
        print(action, mode, reply["status"], flush=True)
        return reply

    def snapshot(self):
        current = self.store / "current"
        history = self.call("History", self.component)["result"]
        return {"current": os.readlink(current), "manifestHash": sha(current / "program.manifest.json"),
                "artifactHash": sha(current / "program"), "revisionHash": sha(current / "revision.json"),
                "revisions": sorted(p.name for p in (self.store / "revisions").iterdir()), "history": history["items"]}

    def edit(self, before, after):
        fn = self.call("Query", self.component, relation="find", kind="function", name="mapEarlier")["result"]
        assert fn["total"] == 1
        rows = self.call("Query", self.component, relation="operations", id=fn["items"][0]["id"],
                         limit=1000, fields=["id", "hash", "name"])["result"]["items"]
        target, = [r for r in rows if r["name"] == before]
        return [{"op": "replace", "target": target["id"], "expect": {"hash": target["hash"]},
                 "value": [after, "a.start", "b.start"]}]


def qualify(work, component):
    test = Qualification(work, component)
    init = test.call("Init", None, source=str(SOURCE), reason="SH2 OFF baseline")
    r1 = init["revision"]
    current = test.store / "current"
    original = test.snapshot()
    initial_cache = load(current / "cache.json")
    initial_build = init["result"]
    assert "sh2Control" not in initial_cache and "sh2Control" not in load(current / "program.manifest.json")
    assert original["artifactHash"] == initial_build["artifactHash"]

    rebuild = test.call("Build", component)["result"]
    rebuilt = Path(rebuild["program"])
    controlled_manifest = load(Path(str(rebuilt) + ".manifest.json"))
    control = controlled_manifest["sh2Control"]
    witness = load(Path(str(rebuilt) + ".build") / "sh2-module.json")
    assert control == witness["authority"]["admissionID"]
    assert rebuild["incremental"]["cache"] != initial_cache["seal"]
    assert rebuild["incremental"]["objects"]["rebuilt"] and not rebuild["incremental"]["objects"]["reused"]
    assert rebuild["artifactHash"] == original["artifactHash"] == sha(rebuilt)
    assert rebuilt.read_bytes() == (current / "program").read_bytes()
    assert rebuild["buildID"] != initial_build["buildID"] and original == test.snapshot()

    changes = test.edit("<", "<=")
    patch = test.call("Patch", component, baseRevision=r1, changes=changes, reason="SH2 use inclusive start ordering")
    r2 = patch["revision"]
    assert r1 != r2 and patch["result"]["published"]
    new_cache = load(current / "cache.json")
    stats = patch["result"]["analysis"]
    objects = patch["result"]["incremental"]["objects"]
    assert new_cache["environment"] != initial_cache["environment"] and new_cache["sh2Control"] == control
    assert stats["analyzed"] and not stats["reused"] and set(stats["invalidated"]) == set(initial_cache["entries"])
    assert objects["rebuilt"] and not objects["reused"]
    accepted = test.snapshot()
    assert [row["revision"] for row in accepted["history"]] == [r2, r1]
    assert accepted["history"][0]["parent"] == r1 and accepted["artifactHash"] == patch["result"]["artifactHash"]
    assert load(current / "program.manifest.json")["sh2Control"] == control

    corrupt = work / "bad" / "program"
    corrupt.parent.mkdir()
    for suffix in (".manifest.json", ".sh2.json"):
        shutil.copyfile(str(component) + suffix, str(corrupt) + suffix)
    image = bytearray(component.read_bytes())
    image[-1] ^= 1
    corrupt.write_bytes(image)
    repairing = test.edit("<=", "<")
    failure = test.call("Patch", corrupt, rejected=True, baseRevision=r2, changes=repairing,
                        reason="Must reject an unadmitted component")
    diagnostic, = failure["diagnostics"]
    assert diagnostic["code"] == "BuildFailed" and diagnostic["reason"] == "CompilerRejected", diagnostic
    detail = diagnostic["detail"]
    assert (detail["code"], detail["stage"], detail["detail"]) == ("ComponentAdmission", "bootstrap", "elfHash"), detail
    after_rejection = test.snapshot()
    assert failure["revision"] == r2 and failure["published"] is False and accepted == after_rejection

    stale = test.call("Patch", component, rejected=True, baseRevision=r1, changes=changes)
    conflict, = stale["diagnostics"]
    assert conflict["code"] == "RevisionConflict" and conflict["expected"] == r1 and conflict["actual"] == r2, conflict
    after_conflict = test.snapshot()
    assert stale["revision"] == r2 and stale["published"] is False and accepted == after_conflict
    verified = test.call("Verify", component)["result"]
    assert verified["status"] == "Accepted" and not verified["diagnostics"]
    assert (verified["buildID"], verified["artifactHash"]) == (patch["result"]["buildID"], accepted["artifactHash"])
    rotation = rotated_policy(work, component, current / "program", verified["buildID"], control)
    return {"format": "AURA.SH2.R17Qualification/1", "status": "Accepted", "test": "T8",
            "command": ["python3", "-B", "tests/core1/sh2_r17.py", "--component", "$COMPONENT", "--output", "$OUTPUT"],
            "platform": os.uname().sysname + " " + os.uname().machine, "python": sys.version.split()[0],
            "environment": {"LC_ALL": "C", "PYTHONHASHSEED": "11", "AURA_SH2_COMPONENT": str(component),
                            "AURA_MAX_PROJECT_BYTES": os.environ.get("AURA_MAX_PROJECT_BYTES"),
                            "AURA_MAX_SPECIALIZATIONS": os.environ.get("AURA_MAX_SPECIALIZATIONS")},
            "component": control, "componentELF": sha(component),
            "tamperedELF": sha(corrupt), "initial": original, "unchangedSource": {
                "sourceHash": original["history"][0]["sourceHash"], "offELF": original["artifactHash"], "onELF": sha(rebuilt),
                "offBuildID": initial_build["buildID"], "onBuildID": rebuild["buildID"], "bytesEqual": True,
                "offCacheSeal": initial_cache["seal"], "onCacheSeal": rebuild["incremental"]["cache"],
                "objects": rebuild["incremental"]["objects"]},
            "patch": {"oldSemanticEnvironment": initial_cache["environment"], "newSemanticEnvironment": new_cache["environment"],
                      "analysis": stats, "objects": objects}, "afterSuccess": accepted, "afterRejection": after_rejection,
            "afterConflict": after_conflict, "verify": {k: verified[k] for k in ("status", "buildID", "artifactHash", "diagnostics")},
            "privatePolicyRotation": rotation, "events": test.events}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-sh2-r17-") as directory:
        # Admission sidecars form a bundle at the public output name (which can be a symlink).
        result = qualify(Path(directory), args.component.absolute())
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
