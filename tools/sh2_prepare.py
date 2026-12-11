"""Reproduce the SH2 module probe using the O8 release in a temporary producer directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
P0 = "0a22a2cd195712aea44bd6eaa7d6258bc2f70961"
O7 = "d82b75bd0c8c652c6b29f5a72e852c2458c00f82"
SOURCE = "native/sh2-module-probe/project.cj1"
POLICY = ROOT/"manifests/sh2-admission.json"
DISPATCH = {"LC_ALL":"C", "LANG":"C", "PATH":"/usr/bin:/bin", "PYTHONHASHSEED":"0", "PYTHONDONTWRITEBYTECODE":"1"}


class ComponentRelease(NamedTuple):
    revision: str
    source: str
    policy: Path
    descriptor: str
    format: str
    role: str
    interface: str


SH2 = ComponentRelease(P0,SOURCE,POLICY,".sh2.json","AURA.SH2.SuccessorAdmission/1",
                       "sh2.module-control/1","AURA.SH2.ModuleProbe/1")


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def hash_bytes(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def load(path):
    return json.loads(path.read_bytes())


def producer(directory, revision=P0):
    """Only materialize versioned P0 inputs. No objects are taken from today's build directory."""
    core0 = "archive/core0-rc1/"
    paths = ["aura", "tools", "manifests", "native/core1-compiler", "runtime", "catalog", "schemas",
             "evidence/core1/r9-products.zip", "evidence/core1/r9-compiler.manifest.json",
             "evidence/optimization/o8-build-manifest.json"]
    paths.extend(f"evidence/core1/r{i}-build-manifest.json" for i in range(10,16))
    paths.extend(core0 + name for name in ("native", "catalog", "schemas", "tests", "tools", "platform", "manifests",
                                           "w1", "w2", "w3", "w4", "w5", "w6", "w7", "evidence/bootstrap/w8.10/aura-stage2",
                                           "evidence/bootstrap/w8.10/aura-stage2.manifest.json"))
    directory.mkdir()
    with TemporaryDirectory(prefix="sh2-archive-") as tmp:
        archive = Path(tmp)/"inputs.tar"
        subprocess.run(["git", "archive", "--format=tar", "-o", archive, revision, "--", *paths], cwd=ROOT, check=True)
        with tarfile.open(archive, "r:") as bundle:
            bundle.extractall(directory, filter="data")
    require(load(directory/"evidence/optimization/o8-build-manifest.json")["finalProducer"] == O7, "O8 producer")


def invoke(root, args):
    result = subprocess.run(["sh", root/"aura", *args], cwd=root, env=DISPATCH,
                            capture_output=True, timeout=600)
    if result.returncode:
        raise ValueError((result.stdout + result.stderr).decode(errors="replace")[-3500:])
    record = json.loads(result.stdout)
    require(record["status"] == "Accepted" and not record["diagnostics"], "P0 refused")
    return record


def release(root, target, trusted_id=None, component=SH2):
    project = root/component.source
    built = invoke(root, ["build", project, "--output", target])
    manifest_path = Path(str(target) + ".manifest.json")
    manifest = load(manifest_path)
    # Enrollment trusts the owner's isolated P0 build. Reproduction must agree with the recorded owner pin.
    trusted_id = trusted_id or built["buildID"]
    verified = invoke(root, ["verify", target, "--source", project, "--build-id", trusted_id])
    graph = load(Path(str(target)+".build")/"provenance.json")
    env = graph["environment"]
    image = target.read_bytes()
    require(verified["artifactHash"] == built["artifactHash"] == manifest["artifactHash"] == hash_bytes(image)
            and verified["buildID"] == built["buildID"] == manifest["buildID"] == trusted_id
            and verified["root"] == manifest["consistency"]["root"], "independent product identity")
    r9 = load(root/"evidence/core1/r9-compiler.manifest.json")
    require(manifest["compiler"]["buildID"] == r9["buildID"] and env["native"] == r9["artifactHash"], "R9")
    receipt = {"release":"R16/1", "git":component.revision, "source":"native/core1-compiler/consistency_gate.py",
               "implementation":env["repo"]["native/core1-compiler/consistency_gate.py"],
               "result":verified}
    rule = {"format":component.format, "role":component.role,
            "interface":component.interface, "buildID":trusted_id, "elfHash":hash_bytes(image),
            "elfBytes":len(image), "target":manifest["target"], "abi":manifest["abi"],
            "profile":{"id":manifest["languageProfile"], "version":manifest["profileVersion"], "requires":manifest["requires"]},
            "sources":{component.source:hash_bytes(project.read_bytes())}, "manifestHash":hash_bytes(manifest_path.read_bytes()),
            "parent":{"git":component.revision, "finalProducer":O7, "o8Manifest":hash_bytes((root/"evidence/optimization/o8-build-manifest.json").read_bytes()),
                      "compiler":manifest["compiler"], "r7":r9["producer"], "stage2":r9["bootstrap"]},
            "verifier":receipt, "provenance":manifest["consistency"]["provenance"],
            "repoInputs":env["repo"], "tools":env["tools"], "libraries":env["libraries"]}
    return rule


def prepare(output, proposal=None, component=SH2):
    output = output.absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    authority = None if proposal else load(component.policy)
    with TemporaryDirectory(prefix="aura-sh2-p0-") as tmp:
        root = Path(tmp)/"producer"
        producer(root,component.revision)
        src = root/component.source
        src.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT/component.source, src)
        if authority:
            require(authority["sources"] == {component.source: hash_bytes(src.read_bytes())}, "owner source pin")
        # Stage privately until the independent verifier and all owner pins agree.
        sealed = Path(tmp)/"verified"/"probe"
        sealed.parent.mkdir()
        trusted = authority["buildID"] if authority else None
        if proposal and component != SH2:
            # Issue the reference outside the candidate's output store before invoking its verifier.
            reference = Path(tmp)/"owner-reference"/"image"
            reference.parent.mkdir()
            trusted = invoke(root, ["build",src,"--output",reference])["buildID"]
        observed = release(root, sealed, trusted, component)
        if proposal:
            require(component.policy.resolve() != proposal.resolve(), "use a separate owner proposal")
            proposal.parent.mkdir(parents=True, exist_ok=True)
            proposal.write_bytes(canonical(observed) + b"\n")
        else:
            require(observed == authority, "build or verifier differs from owner admission record")
        # Existing atomic-ELF publication allows a repeat or explicit recovery at the same path.
        import sys
        sys.path.insert(0, str(root/"native/core1-compiler"))
        from publication import publish
        manifest = load(Path(str(sealed) + ".manifest.json"))
        ir = Path(str(sealed) + ".build")
        from_path = {p.name:p for p in ir.iterdir()}
        publish(output, sealed, manifest, from_path)
        descriptor = Path(str(output) + component.descriptor)
        with TemporaryDirectory(prefix=".sh2-role-", dir=output.parent) as staged:
            candidate = Path(staged)/"claim"
            candidate.write_bytes(canonical(observed) + b"\n")
            os.replace(candidate, descriptor)
    return {"status":"Accepted", "mode":"owner-proposal" if proposal else "reproduction",
            "parentGit":component.revision, "buildID":observed["buildID"], "elfHash":observed["elfHash"],
            "verifierRoot":observed["verifier"]["result"]["root"], "environment":DISPATCH}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--proposal", type=Path, help="write a proposed owner rule for separate review")
    args = parser.parse_args()
    print(json.dumps(prepare(args.output, args.proposal), sort_keys=True))
