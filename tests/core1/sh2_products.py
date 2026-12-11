"""SH2 release-owner reference products and T7/T9 checks through the public driver."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "examples/physical-memory/project.cj1"
PINS = ROOT / "evidence/self-hosting/sh2-products.json"
R16 = ROOT / "evidence/core1/r16-build-manifest.json"


def load(path):
    return json.loads(path.read_bytes())


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n")


def sha(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def command(args, *, failure=None):
    env = os.environ.copy()
    env.pop("AURA_SH2_COMPONENT", None)
    p = subprocess.run(["sh", ROOT/"aura", *args], cwd=ROOT, env=env, capture_output=True, timeout=300)
    assert p.stdout, (args, p.returncode, p.stderr)
    row = json.loads(p.stdout)
    expected = 1 if failure else 0
    assert p.returncode == expected and row["status"] == ("Rejected" if failure else "Accepted"), (args, row, p.stderr)
    if failure:
        assert row["diagnostics"][0]["code"] == failure, (row, failure)
    return row


def build(output, component=None, *, source=PROJECT, failure=None):
    flags = ["--sh2-component", component] if component is not None else []
    return command(["build", source, "--output", output, *flags], failure=failure)


def verify(output, pin, *, failure=None):
    return command(["verify", output, "--source", PROJECT, "--build-id", pin], failure=failure)


def state(output):
    ir = Path(str(output) + ".build")
    manifest = Path(str(output) + ".manifest.json")
    return {"current": os.readlink(Path(str(output) + ".artifacts")/"current"),
            "manifest": sha(manifest), "elf": sha(output), "buildID": load(manifest)["buildID"],
            "files": {p.name: sha(p) for p in sorted(ir.iterdir())}}


def issue(component, target, scratch):
    """Owner action in a separate clean workspace. Qualification never calls this."""
    assert not target.exists(), "write a new owner proposal, never overwrite the reference"
    expected = load(R16)["products"]["physical"]["elf"]
    result = {"format":"AURA.SH2.ReferenceProducts/1", "project":sha(PROJECT), "historicalELF":expected}
    for role, participant in (("ordinary", None), ("controlled", component)):
        output = scratch/role/"program"
        row = build(output, participant)
        assert sha(output) == expected
        receipt = verify(output, row["buildID"])
        result[role] = {k:receipt[k] for k in ("artifactHash","buildID","root","status")}
    assert result["ordinary"]["buildID"] != result["controlled"]["buildID"]
    save(target, result)


def qualify(component, scratch):
    pins = load(PINS)
    assert pins["historicalELF"] == load(R16)["products"]["physical"]["elf"] and pins["project"] == sha(PROJECT)
    out = scratch/"first"/"program"
    trusted = pins["controlled"]["buildID"]
    def positive(output, role):
        run = build(output, component if role=="controlled" else None)
        assert run["buildID"] == pins[role]["buildID"] and sha(output) == pins["historicalELF"], run
        receipt = verify(output, pins[role]["buildID"])
        assert all(receipt[k] == v for k,v in pins[role].items())
        manifest = load(Path(str(output)+".manifest.json"))
        assert ("sh2Control" in manifest) == (role=="controlled") and manifest["consistency"]
        return state(output)
    ordinary = positive(out, "ordinary")
    before = positive(out, "controlled")
    temp = scratch/"invalid-source"
    shutil.copytree(PROJECT.parent, temp)
    f = temp/"map.cj1"
    doc = load(f)
    doc["functions"].append(doc["functions"][0])
    f.write_text(json.dumps(doc))
    duplicate = build(out, component, source=temp/"project.cj1", failure="DuplicateDefinition")
    diag = duplicate["diagnostics"][0]
    evidence = diag["sh2"]["wire"]
    assert diag["detail"] == "mapCode" and diag["stage"] == "semantic" and duplicate["lastAccepted"] == "frontend"
    assert evidence["rawHash"] == sha(f) and evidence["observation"]["status"] == "Rejected"
    assert not duplicate["published"] and state(out) == before
    assert verify(out, trusted)["buildID"] == trusted
    # A reader failure must precede invocation even if the configured executable does not exist.
    f.write_bytes(b"{")
    invalid = build(out, scratch/"absent", source=temp/"project.cj1", failure="InvalidCJ1")
    after_refusal = state(out)
    assert invalid["diagnostics"][0]["sh2Invocation"] == "not-started" and after_refusal == before
    refusals = {}
    for filename, code in (("structured.o","ObjectIdentity"), ("program","ELFIdentity")):
        copied = scratch/code/"program"
        copied.parent.mkdir()
        shutil.copyfile(out,copied)
        shutil.copyfile(str(out)+".manifest.json",str(copied)+".manifest.json")
        shutil.copytree(str(out)+".build",str(copied)+".build")
        target = copied if filename=="program" else Path(str(copied)+".build")/filename
        assert target.read_bytes()[:4] == b"\x7fELF"
        original = sha(target)
        with target.open("r+b") as stream:
            stream.seek(-1,2)
            byte = stream.read(1)[0]
            stream.seek(-1,2)
            stream.write(bytes([byte ^ 1]))
        refused = verify(copied, trusted, failure=code)
        assert refused["stage"] == "consistency" and state(out) == before
        assert verify(out, trusted)["buildID"] == trusted
        refusals[filename] = {"expected":code, "actual":refused["diagnostics"][0]["code"], "exit":1,
                              "before":original, "after":sha(target), "previousVerifyExit":0}
    restored = positive(out, "ordinary")
    assert restored == ordinary
    repeats = [positive(scratch/"second-clean"/"program","controlled"),positive(out,"controlled")]
    assert repeats == [before, before]
    return {"expected":"R16 pin and all intermediate bytes identical in independent directories and after recovery",
            "T7":{"buildExit":0, "externalVerifyExit":0, "trusted":pins["controlled"], "damage":refusals,
                  "previousBefore":before["current"],"previousAfterRefusal":after_refusal["current"],
                  "duplicate":{"expected":"DuplicateDefinition", "exit":1, "rawHash":evidence["rawHash"],
                               "returned":evidence["observation"],"lastAccepted":duplicate["lastAccepted"]},
                  "readerBeforeCall":invalid["diagnostics"][0],
                  "explicitOrdinaryRecovery":restored["buildID"]},
            "T9":{"controlled":before,"independentClean":repeats[0]["buildID"],"repeated":repeats[1]["buildID"],
                  "ordinary":ordinary["buildID"],"allIntermediateHashesEqual":True,
                  "environment":{"PROJECT":str(PROJECT),"OUTPUT":str(out),
                                 "TRUSTED_PRODUCT_BUILD_ID":trusted}}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--issue-products",type=Path)
    mode.add_argument("--output",type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-sh2-products-") as directory:
        if args.issue_products:
            issue(args.component.absolute(),args.issue_products,Path(directory))
        else:
            save(args.output,qualify(args.component.absolute(),Path(directory)))
    print("SH2 reference products verified")
