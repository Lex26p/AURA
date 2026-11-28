"""Identity of the Linux compiler process, its source build and its data adapter."""
import os
from pathlib import Path

from native.stage1.identity import platform_inputs as inherited_platform_inputs
from w5.support import ROOT, bounded, check, parse, sha, wire


def platform_inputs():
    files = inherited_platform_inputs()
    for name in ("adapter.py", "codec.py", "identity.py", "profile.json", "frontend-tables.json"):
        path = "native/stage2/" + name
        files[path] = sha(bounded(ROOT / path))
    return files


def build_id(manifest):
    final = {"validationID","buildID","artifactHash","elfBytes","stackProof","linkedDefinitions"}
    inputs = {k:v for k,v in manifest.items() if k not in final}
    return sha(b"aura:bootstrap-compiler:build:2\0" + wire(inputs))


def validation_id(manifest):
    inputs = {k:v for k,v in manifest.items() if k != "validationID"}
    return sha(b"aura:bootstrap-compiler:validation:2\0" + wire(inputs))


def compiler_release(executable):
    exe = Path(executable)
    receipt = parse(bounded(exe.with_name(exe.name + ".manifest.json")))
    g = receipt.get("generation")
    check(type(g) is int and g in (1,2) and receipt.get("compilerVersion") == f"Stage{g}/W8.10",
          "ProvenanceMismatch","compiler generation")
    check(receipt["format"] == "AURA.BuildManifest/1" and receipt["compilerID"] == "auraStage1" and
          validation_id(receipt) == receipt["validationID"] and build_id(receipt) == receipt["buildID"] and
          sha(wire(receipt["stage0Inputs"])) == receipt["stage0BuildID"],
          "ProvenanceMismatch","compiler release manifest")
    if g == 2:
        producer = receipt["producer"]
        check(producer.get("generation") == 1 and producer.get("compilerVersion") == "Stage1/W8.10" and
              (producer.get("revision"),producer.get("root")) == (receipt["revision"],receipt["root"]),
              "ProvenanceMismatch","Stage 1 producer of the pinned Stage 2 source")
    raw = bounded(exe)
    check(sha(raw) == receipt["artifactHash"],"ArtifactHashMismatch","compiler ELF")
    marker = f"AURA.STAGE{g}.BUILD={receipt['buildID']}".encode("ascii") + b"\0"
    check(raw.count(marker) == 1,"ProvenanceMismatch","embedded compiler build")
    check(receipt["platformInputs"] == platform_inputs(),"ComponentIdentity","compiler platform inputs")
    return {k:receipt[k] for k in ("generation","compilerID","compilerVersion","stage0BuildID",
                                   "revision","root","buildID","artifactHash","validationID")}


def validate_compiler(executable, generation=None):
    producer = compiler_release(executable)
    check(generation is None or producer["generation"] == generation,
          "ProvenanceMismatch","platform generation of running host")
    active = Path("/proc") / str(os.getppid()) / "exe"
    check(os.path.samefile(active,executable) and sha(bounded(active)) == producer["artifactHash"],
          "ArtifactHashMismatch","parent compiler process")
    return producer
