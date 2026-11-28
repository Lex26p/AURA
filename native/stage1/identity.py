"""Inputs of the external Linux adapter, separate from a user's project identity."""
import os
from pathlib import Path

from w5.support import ROOT, bounded, check, parse, sha, wire


def platform_inputs():
    names = {
        "native/driver/abi.py","native/driver/toolchain.py","native/driver/stages.py",
        "native/frontend/abi.py","native/frontend/engine.py","native/frontend/capture.py",
        "native/semantic/abi.py","native/semantic/transport.py","native/backend/abi.py",
        "native/backend/api.py","native/semantic/api.py","native/frontend/tables.json",
        "native/semantic/literals.json","native/backend/literals.json",
        "w6/common.py","w6/machine.py","w6/decoder.py","w6/image.py","w6/evidence.py",
        "w5/elf.py","w5/publish.py","w5/support.py","w5/driver.py","w5/units.py",
        "w5/core0.ld","w5/start.s.in","w4/machine-ops-1.json","w4/manifest.json",
        "tests/cj1.py","tests/legacy034.py","catalog/results.json","catalog/operations.json",
        "schemas/cj1-profile.json","schemas/core0.json",
    }
    directory = ROOT/"native/stage1"
    for name in ("identity.py","adapter.py","w5_port.py","codec.py","guard.py"):
        names.add((directory/name).relative_to(ROOT).as_posix())
    # Frozen W5 and the portable result classes import some producer modules
    # at module scope. Their file identities are recorded even when their
    # compiler functions are forbidden in the external adapter.
    imported = {
        "native/cj1":"provider qualified", "native/frontend":"api reference",
        "w1":"__init__ frontend input references resolve wire",
        "w2":"__init__ artifact certificates effects flow memory semantic typing_core validator",
        "w3":"__init__ api calls dependencies graph lowering source ssa_check validation wire",
        "w4":"allocation_check api codegen control isa layout model semantic_checks transfers validation wire",
        "w5":"__init__ inputs", "w6":"harness pipeline provenance", "w7":"runner",
    }
    for group, modules in imported.items():
        names.update(f"{group}/{module}.py" for module in modules.split())
    return {name:sha(bounded(ROOT/name)) for name in sorted(names)}


def validation_id(manifest):
    body = {k:v for k,v in manifest.items() if k != "validationID"}
    return sha(b"aura:stage1:validation:1\0" + wire(body))


def stage1_build_id(manifest):
    final = {"validationID","buildID","artifactHash","elfBytes","stackProof","linkedDefinitions"}
    inputs = {k:v for k,v in manifest.items() if k not in final}
    return sha(b"aura:stage1:build:1\0" + wire(inputs))


def compiler_release(executable):
    path = Path(executable)
    receipt = parse(bounded(path.with_name(path.name + ".manifest.json")))
    check(receipt["format"] == "AURA.BuildManifest/1" and validation_id(receipt) == receipt["validationID"],
          "ProvenanceMismatch","Stage 0 build receipt")
    check(stage1_build_id(receipt) == receipt["buildID"]
          and sha(wire(receipt["stage0Inputs"])) == receipt["stage0BuildID"],
          "ProvenanceMismatch","compiler and Stage 0 build identities")
    raw = bounded(path)
    check(sha(raw) == receipt["artifactHash"],"ArtifactHashMismatch","Stage 1 ELF")
    check(raw.count(b"AURA.STAGE1.BUILD="+receipt["buildID"].encode("ascii")+b"\0") == 1,
          "ProvenanceMismatch","embedded compiler BuildID")
    check(receipt["platformInputs"] == platform_inputs(),"ComponentIdentity","registered platform adapter inputs")
    return {k:receipt[k] for k in (
        "compilerID","compilerVersion","stage0BuildID","revision","root","buildID","artifactHash","validationID")}


def validate_compiler(executable):
    producer = compiler_release(executable)
    running = Path("/proc")/str(os.getppid())/"exe"
    check(os.path.samefile(running,executable) and sha(bounded(running)) == producer["artifactHash"],
          "ArtifactHashMismatch","running Stage 1 ELF")
    return producer
