"""Check the W8 workspace manifest and its anchors without rebuilding the compiler."""
import ast
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from graphlib import TopologicalSorter
from pathlib import Path

from migration_contract import check as check_token

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = "b37c635bfa42d2e21dbfc25d8b82badcff6bf42b27ce5a3bd8d16a017363d793"
FREEZE = "sha256:190d039963d8e25e1a962b776a4695f0c51faa608ad1664ee208a346f8c08b3e"
STATES = ("PythonOnly", "AURAPrototype", "AURABuilt", "DifferentiallyValidated",
          "Integrated", "DefaultAURA", "RetiredPython")
REQUIRED = {
    "cj1-uint-token", "cj1-decoder", "canonical-reader", "schema-validator", "identity-resolver",
    "module-resolver", "snapshot-resolver", "type-resolver", "type-checker", "ownership-analyzer",
    "borrow-checker", "initialization-analyzer", "effect-analyzer", "control-flow-analyzer",
    "sir-builder", "sir-validator", "oir-builder", "cfg-builder", "ssa-builder", "memory-dependency-analyzer",
    "oir-validator", "mir-builder", "mir-validator", "instruction-selector", "register-allocator",
    "stack-frame-builder", "abi-lowering", "x64-codegen", "compiler-driver", "assembler-integration",
    "linker-integration", "runtime-bootstrap", "elf-validator", "reference-oracles",
    "differential-validation", "program-generator", "mutation-testing", "reproducibility", "provenance"
}


def require(condition, context):
    if not condition:
        raise ValueError(context)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def workspace_file(name):
    path = (ROOT / name).resolve()
    require(not Path(name).is_absolute() and path.is_relative_to(ROOT) and path.is_file(), name)
    return path


def read(name):
    return json.loads(workspace_file(name).read_bytes())


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def verify_baseline(registry):
    path = ROOT / registry["baseline"]["path"]
    require(digest(path.read_bytes()) == ARCHIVE == registry["baseline"]["archiveSHA256"], "RC1 archive")
    with tarfile.open(path) as archive:
        manifest = archive.extractfile("AURA-Core0-RC1/RELEASE.json").read()
    require(manifest == (ROOT/"w7/release/RELEASE.json").read_bytes(), "RC1 inventory")
    entries = json.loads(manifest)["files"]
    # Hash only the known paths in the accepted manifest. Never crawl unrelated trees.
    for name, expected in entries.items():
        require("sha256:" + digest((ROOT/name).read_bytes()) == expected, name)
    old = read("w7/results/freeze.json")
    freeze = old.pop("freezeID")
    require("sha256:" + digest(wire(old)) == freeze == FREEZE == registry["baseline"]["freezeID"], "FreezeID")
    summary = read("w7/release/qualification.json")
    require(summary["freezeID"] == freeze and summary["verifiedArchive"]["sha256"] == ARCHIVE, "W7 release")
    for name, expected in summary["receipts"].items():
        require(digest((ROOT/name).read_bytes()) == expected, name)
    return len(entries)


def symbol(entry):
    filename, _, qualified = entry.partition("#")
    path = workspace_file(filename)
    if qualified:
        node = ast.parse(path.read_bytes())
        for part in qualified.split("."):
            node = next((child for child in node.body if getattr(child, "name", None) == part), None)
            require(node is not None, entry)


def verify_native_build(row):
    """Bind the W8.2 migration entry to the retained bytes and scoped worker verdict."""
    ref = row["nativeBuild"]
    raw = workspace_file(ref["path"]).read_bytes()
    require("sha256:" + digest(raw) == ref["sha256"], "component manifest hash")
    native = json.loads(raw)
    require(native["ComponentID"] == row["ComponentID"] and native["Contract"] == row["contractVersion"]
            and native["ProtocolVersion"] == 1 and native["CompilerFreezeID"] == FREEZE,
            "native component identity")
    require(native["ELFHash"] == row["nativeArtifactHash"] ==
            "sha256:" + digest(workspace_file(native["WorkerPath"]).read_bytes()), "worker bytes")
    require(native["ObjectHash"] == "sha256:" + digest(workspace_file(native["ObjectPath"]).read_bytes()),
            "retained AURA object")
    for path, expected in native["SourceHashes"].items():
        require("sha256:" + digest(workspace_file(path).read_bytes()) == expected, path)
    proof = read(native["QualificationPath"])
    ident = proof.pop("validationID")
    require(ident == "sha256:" + digest(b"aura:w8.2:host-qualification:1\0" + wire(proof))
            and ident == row["ValidationID"] == native["ValidationID"], "worker qualification identity")
    require(proof["status"] == "Accepted" and proof["worker"] == native["ELFHash"] and
            proof["tokenObject"] == native["ObjectHash"] and proof["revision"] == native["SourceRevision"],
            "worker qualification scope")
    require("sha256:" + digest(workspace_file("evidence/bootstrap/w8.2/hosted").read_bytes()) == native["HostedELFHash"] and
            proof["hostedValidationID"] == native["HostedValidationID"] != ident, "hosted qualification")
    folder = workspace_file(native["QualificationPath"]).parent
    for field, name in (("buildManifestHash", "hosted.manifest.json"), ("linkMap", "worker.map"),
                        ("linkProof", "link-proof.json"), ("abiProbe", "abi.json")):
        require("sha256:" + digest((folder / name).read_bytes()) == proof[field], name)
    for name in ("linux-io.o", "worker-host.o", "token.o"):
        require(digest((folder / name).read_bytes()) == native["LinkInputs"][name], name)
    hosted = json.loads((folder / "hosted.w7.json").read_bytes())
    hosted_id = hosted.pop("validationID")
    require(hosted_id == native["HostedValidationID"] ==
            "sha256:" + digest(b"aura:w7:validation:1\0" + wire(hosted)), "hosted W7 receipt")
    trials_ref = row["migrationEvidence"]["nativeTrials"]
    trials_bytes = workspace_file(trials_ref["path"]).read_bytes()
    require("sha256:" + digest(trials_bytes) == trials_ref["sha256"], "native trials receipt")
    trials = json.loads(trials_bytes)
    require(trials["status"] == "Accepted" and trials["buildValidationID"] == ident and
            trials["workerHash"] == native["ELFHash"] and trials["objectHash"] == native["ObjectHash"],
            "native trials cover another build")
    for key, path in (("suiteHash", "tests/native_cj1.py"), ("hostHash", "native/cj1/host.py"),
                      ("fixtureHash", "fixtures/migration/cj1-uint-token-v1.json")):
        require("sha256:" + digest(workspace_file(path).read_bytes()) == trials[key], path)
    return native["ELFHash"]


def check_selection(row):
    key = row["ComponentID"]
    status = row["migrationStatus"]
    require(status in STATES, key)
    index = STATES.index(status)
    expected = "aura" if index >= STATES.index("DefaultAURA") else "bootstrap"
    require(row["activeImplementation"] == expected, "active default: " + key)
    if index < STATES.index("DifferentiallyValidated"):
        return
    gates = (("DifferentiallyValidated","differential"), ("Integrated","integration"),
             ("DefaultAURA","defaultDecision"), ("RetiredPython","ownerRetirement"))
    artifact = row.get("nativeArtifactHash", "")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", artifact), "native artifact: " + key)
    for state, kind in gates:
        if index >= STATES.index(state):
            ref = row.get("migrationEvidence", {}).get(kind, {})
            require(ref.get("path") and ref.get("sha256"), "missing " + kind + ": " + key)
            raw = workspace_file(ref["path"]).read_bytes()
            require("sha256:" + digest(raw) == ref["sha256"], ref["path"])
            decision = json.loads(raw)
            for name, value in (("kind",kind), ("status","Accepted"), ("ComponentID",key),
                                ("artifactHash",artifact), ("contractVersion",row["contractVersion"])):
                require(decision.get(name) == value, (key,kind,name))
            if kind == "differential":
                require(decision.get("validationID") and decision["validationID"] == row["ValidationID"], key)


def verify_registry(registry):
    require(registry["format"] == "AURA.BootstrapMigration/1" and
            re.fullmatch(r"W8\.(?:[1-9]|10)", registry["stage"]), "wrong checkpoint")
    require(tuple(registry["lifecycle"]) == STATES, "lifecycle")
    components = {c["ComponentID"]:c for c in registry["components"]}
    require(len(registry["components"]) == len(components) and REQUIRED <= components.keys(), "component inventory")
    require(registry["firstComponent"] == "cj1-uint-token", "candidate")
    for key, row in components.items():
        require(row["name"] and row["language"] and row["contractVersion"] and row["currentImplementation"], key)
        for entry in row["currentImplementation"]:
            symbol(entry)
        require(set(row["dependencies"]) <= components.keys() and key not in row["dependencies"], key)
        if registry["stage"] == "W8.1":
            require(row["migrationStatus"] == "PythonOnly" and row["acceptedRevision"] == FREEZE, key)
        if key == "cj1-uint-token" and row["migrationStatus"] == "AURABuilt":
            verify_native_build(row)
        check_selection(row)
        evidence = read(row["testCoverage"]["path"])
        if row["ValidationID"] is not None:
            require(evidence["status"] == "Accepted" and evidence["validationID"] == row["ValidationID"], key)
        elif row["testCoverage"]["scope"] == "RC1 campaign":
            require(evidence["status"] == "Accepted", key)
    list(TopologicalSorter({k:r["dependencies"] for k,r in components.items()}).static_order())
    return len(components)


def verify_probe():
    proof = read("evidence/bootstrap/w8.1-native-probe.json")
    ref = read("w7/results/historical.json")["rows"]["F-modules"]
    v = proof["newValidation"].copy()
    ident = v.pop("validationID")
    require(ident == "sha256:" + digest(b"aura:w7:validation:1\0" + wire(v)), "probe identity")
    require(v["status"] == "Accepted" and v["stages"] == dict.fromkeys(
        ("frontend","sir","oir","mir","assembly","object","elf","execution"), "Accepted"), "probe stages")
    require(all(v[k] == ref[k] for k in ("revision","buildID","artifactHash","root")), "changed build")
    require(v["observed"] == {"exitCode":109,"packetsHex":[],"stdoutHex":"","stderrHex":""}, "probe behavior")
    return ident


def verify_recovery():
    sys.path.insert(0, str(ROOT / "tools"))
    from restore_rc1 import check_or_restore, inputs
    archive, manifest = inputs(ROOT)
    names = ["w7/artifacts/history/F-modules/program",
             "w7/artifacts/history/F-modules/program.build/core0.ld", "w7/toolchain-packages.txt"]
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        run = lambda restore: check_or_restore(root, archive, manifest, names, restore)
        require(run(False)["missing"] == 3 and not list(root.iterdir()), "read-only preflight")
        require(run(True)["restored"] == 3 and run(True)["restored"] == 0, "idempotent recovery")
        present = root / names[0]
        present.write_bytes(b"local edit")
        (root / names[-1]).unlink()
        try:
            run(True)
        except ValueError as exc:
            require("left untouched" in str(exc), str(exc))
        else:
            raise ValueError("overwrite of a local change")
        require(present.read_bytes() == b"local edit" and not (root/names[-1]).exists(), "conflict changed files")
    return {"restored":3, "secondRestore":0, "conflictPreserved":True}


def verify_git_recovery():
    """Read pinned sources from Git and exercise only the omitted artifacts in a temp dir."""
    sys.path.insert(0, str(ROOT / "tools"))
    from restore_rc1 import inputs, check_or_restore
    archive, manifest = inputs(ROOT)
    expected = manifest["files"]
    roots = sorted({p.split("/")[0] for p in expected})
    listing = subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", *roots], cwd=ROOT)
    selected = {}
    for entry in filter(None, listing.split(b"\0")):
        meta, name = entry.split(b"\t", 1)
        name = name.decode()
        if name in expected:
            mode, obj, stage = meta.split()
            require(stage == b"0" and (mode == b"100755") == (name in manifest["executable"]), name)
            selected[name] = obj
    objects = sorted(set(selected.values()))
    proc = subprocess.run(["git", "cat-file", "--batch"], cwd=ROOT, input=b"\n".join(objects)+b"\n",
                          capture_output=True, check=True)
    stream = io.BytesIO(proc.stdout)
    hashes = {}
    for want in objects:
        oid, kind, length = stream.readline().split()
        require(oid == want and kind == b"blob", "unexpected Git object")
        hashes[oid] = "sha256:" + digest(stream.read(int(length)))
        require(stream.read(1) == b"\n", "Git batch framing")
    for name, obj in selected.items():
        require(expected[name] == hashes[obj], "Git checkout content differs: " + name)
    omitted = sorted(expected.keys() - selected.keys())
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        result = check_or_restore(root, archive, manifest, omitted, True)
        require(result["restored"] == len(omitted) and not result["missing"], "incomplete restore")
        require(not check_or_restore(root, archive, manifest, omitted, False)["missing"], "missing artifacts")
    return {"gitPinnedFiles":len(selected), "restoredAndRehashed":len(omitted),
            "total":len(expected), "scope":"Git index blobs plus ignored release files in a temporary directory"}


def main():
    registry = read("manifests/migration.json")
    count = verify_registry(registry)
    # A historical integration ValidationID cannot authorize a new default.
    premature = dict(registry["components"][0], migrationStatus="DefaultAURA", activeImplementation="aura",
                     nativeArtifactHash="sha256:"+"0"*64, migrationEvidence={})
    try:
        check_selection(premature)
    except ValueError as exc:
        require("missing differential" in str(exc), str(exc))
    else:
        raise ValueError("promoted a component without differential evidence")
    files = verify_baseline(registry)
    for doc in ("docs/bootstrap-frontend.md","docs/bootstrap-ir.md","docs/bootstrap-toolchain.md",
                "docs/bootstrap-migration.md","docs/W8.2.md","W8.1_ACCEPTANCE.md"):
        path = ROOT/doc
        for ref in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf8")):
            if not ref.startswith(("http:", "https:", "#")):
                require((path.parent/ref.split("#")[0]).exists(), (doc,ref))
    result = {"status":"Accepted", "components":count, "verifiedRC1Files":files, "prematureDefault":"Rejected",
              "recovery":verify_recovery(), "pythonContract":check_token(), "smokeValidationID":verify_probe()}
    first = next(r for r in registry["components"] if r["ComponentID"] == registry["firstComponent"])
    if first["migrationStatus"] == "AURABuilt":
        result["nativeWorker"] = {"status": first["migrationStatus"], "validationID": first["ValidationID"],
                                  "artifact": first["nativeArtifactHash"], "default": first["activeImplementation"],
                                  "finiteTrialsHash": first["migrationEvidence"]["nativeTrials"]["sha256"]}
    return result


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--git-recovery", action="store_true", help="also test every release file absent from the Git index")
    args = cli.parse_args()
    result = main()
    if args.git_recovery:
        result["gitRecovery"] = verify_git_recovery()
    print(json.dumps(result, indent=2))
