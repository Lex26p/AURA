"""Check the W8 workspace manifest and its anchors without rebuilding the compiler."""
import ast
import hashlib
import json
import re
import tarfile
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


def read(name):
    return json.loads((ROOT / name).read_bytes())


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
    path = ROOT/filename
    require(path.is_file(), entry)
    if qualified:
        node = ast.parse(path.read_bytes())
        for part in qualified.split("."):
            node = next((child for child in node.body if getattr(child, "name", None) == part), None)
            require(node is not None, entry)


def verify_registry(registry):
    require(registry["format"] == "AURA.BootstrapMigration/1" and registry["stage"] == "W8.1", "wrong checkpoint")
    require(tuple(registry["lifecycle"]) == STATES, "lifecycle")
    components = {c["ComponentID"]:c for c in registry["components"]}
    require(len(registry["components"]) == len(components) and set(components) == REQUIRED, "component inventory")
    require(registry["firstComponent"] == "cj1-uint-token", "candidate")
    for key, row in components.items():
        require(row["name"] and row["language"] and row["contractVersion"] and row["currentImplementation"], key)
        for entry in row["currentImplementation"]:
            symbol(entry)
        require(set(row["dependencies"]) <= REQUIRED and key not in row["dependencies"], key)
        require(row["migrationStatus"] == "PythonOnly" and row["activeImplementation"] == "bootstrap" and
                row["acceptedRevision"] == FREEZE, "premature promotion: " + key)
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


def main():
    registry = read("manifests/migration.json")
    count = verify_registry(registry)
    files = verify_baseline(registry)
    for doc in ("docs/bootstrap-frontend.md","docs/bootstrap-ir.md","docs/bootstrap-toolchain.md",
                "docs/bootstrap-migration.md","docs/W8.2.md","W8.1_ACCEPTANCE.md"):
        path = ROOT/doc
        for ref in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf8")):
            if not ref.startswith(("http:", "https:", "#")):
                require((path.parent/ref.split("#")[0]).exists(), (doc,ref))
    return {"status":"Accepted", "components":count, "verifiedRC1Files":files,
            "pythonContract":check_token(), "smokeValidationID":verify_probe()}


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
