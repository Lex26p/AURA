"""Private W5 platform calls for W8.8. Only the Core0 controller advances stages."""
from pathlib import Path
import shutil
import tempfile
from time import perf_counter_ns

from native.cj1.qualified import SUBJECT, WORKER
from w5 import elf
from w5.driver import implementation
from w5.publish import NAME, locations, publish
from w5.support import AS_ARGS, LD_ARGS, HERE, ROOT, Fault, attest, bounded, check, parse, sha, tool, toolchain, wire
from w5.units import units
from w6 import machine
from w6.common import Issue, Snapshot
from .abi import STAGES


PRODUCER = "AURA.NativeDriver/W8.8"
MANIFEST = "AURA.BuildManifest/1"
FINAL = {"buildID", "artifactHash", "objects", "units", "link", "symbols", "w4ObjectTextHash",
         "intermediates", "validation", "stageResults", "validationID"}
PLATFORM = {
    "driver": ("abi", "control", "pipeline", "stages", "toolchain"),
    "frontend": ("abi", "api", "capture", "engine"),
    "semantic": ("abi", "api", "transport"),
    "backend": ("abi", "api"),
    "cj1": ("provider", "qualified", "host"),
}


def component_versions():
    """Bind the installed owner registrations, component bytes and host adapters."""
    images, registries = {}, {}
    previous = "manifests/migration.json"
    for name, number in (("frontend", 5), ("semantic", 6), ("backend", 7), ("driver", 8)):
        path = f"manifests/native-{name}.json"
        raw = bounded(ROOT / path)
        registry = parse(raw)
        receipt = ROOT / f"evidence/bootstrap/w8.{number}/component.json"
        check(registry["componentManifest"] == receipt.relative_to(ROOT).as_posix()
              and registry["inherits"] == {"path": previous, "sha256": sha(bounded(ROOT / previous))},
              "ComponentIdentity", path)
        meta_raw = bounded(receipt)
        meta = parse(meta_raw)
        check(sha(meta_raw) == registry["componentManifestSHA256"]
              and sha(bounded(receipt.with_name(name + ".so"))) == meta["image"]
              and sha(bounded(ROOT / "native" / name / (name + ".cj1"))) == meta["source"],
              "ComponentIdentity", name)
        tables = "tables.json" if name == "frontend" else "literals.json"
        check(sha(bounded(ROOT / "native" / name / tables)) == meta["tables"], "ComponentIdentity", tables)
        images[name] = meta["image"]
        registries[name] = sha(raw)
        previous = path
    images["oir"] = images["mir"] = images["backend"]
    images["integer"] = sha(bounded(ROOT / WORKER))
    check(images["integer"] == SUBJECT["ELFHash"], "ComponentIdentity", "integer frontend")
    files = [f"native/{group}/{name}.py" for group, names in PLATFORM.items() for name in names]
    files += ["w6/" + name + ".py" for name in ("machine", "decoder", "image", "common", "ir", "canonical")]
    return {"images": images, "registries": registries,
            "platform": {name: sha(bounded(ROOT / name)) for name in files}}


def build_id(manifest):
    inputs = {key: value for key, value in manifest.items() if key not in FINAL}
    inputs["format"] = "AURA.BuildInputs/1"
    return sha(b"aura:build:1\0" + wire(inputs))


def validation_id(manifest):
    body = {k: v for k, v in manifest.items() if k != "validationID"}
    return sha(b"aura:w8.8:validation:1\0" + wire(body))


def tools_for_build():
    tools = toolchain()
    # W6's independent decoder resolves objdump on PATH; W5 invokes tools on
    # the platform default path. Require both to name the registered bytes.
    decoder = shutil.which(tools["objdump"]["command"])
    check(decoder and sha(bounded(decoder)) == tools["objdump"]["sha256"], "ToolIdentity", "GNU objdump")
    return tools


def hosted(front, mir, control):
    packages = front.model()["packages"]
    project = next(p["project"] for p in packages if p["revisionID"] == front.revision)
    entry = project["entry"]
    key = [front.project, entry["module"], entry["def"]]
    fn = next((f for f in mir["functions"] if f["id"] == key), None)
    sig = fn["signature"] if fn else {}
    external = any(e["kind"] in ("Read", "Write") and e.get("region") in sig["regions"]
                   for e in fn["effects"]["total"]) if fn else False
    reason = control.hosted_entry(fn is not None, len(sig.get("parameters", ())), sig.get("result") == "U8", external)
    if reason:
        raise Fault(reason, {"entry": key, "signature": sig}, stage="bootstrap")
    return packages, fn["symbol"]


class Toolchain:
    def __init__(self, work, front, sir, oir, mir, assembly, components, control):
        self.work = Path(work)
        self.front, self.sir, self.oir, self.mir = front, sir, oir, mir
        self.assembly, self.components, self.control = assembly, components, control
        self.checked_objects = self.linked_image = self.manifest = None
        self.tool_ms = {"as": 0.0, "ld": 0.0}

    def _invoke(self, command, arguments):
        start = perf_counter_ns()
        try:
            tool([command, *arguments], self.work)
        finally:
            self.tool_ms[command] += (perf_counter_ns() - start) / 1_000_000

    def assemble(self):
        model = self.mir.model()
        packages, entry_symbol = hosted(self.front, model, self.control)
        script = bounded(HERE / "core0.ld")
        self.files = {"sources.json": wire(packages), "module.sir": self.sir.export_result(),
                      "module.oir": self.oir.export_result(), "module.mir": self.mir.export_result(),
                      "module.s": self.assembly.encode(), "core0.ld": script}
        self.inputs = {
            "format": "AURA.BuildInputs/1", "compiler": PRODUCER, "frontend": "AURA.NativeFrontend/W8.5",
            "components": self.components, "project": self.front.project, "revision": self.front.revision,
            "root": self.front.root, "sourceHash": sha(self.files["sources.json"]), "sirHash": self.sir.sir_hash,
            "oirHash": self.oir.oir_hash, "mirHash": self.mir.mir_hash, "assemblyHash": sha(self.files["module.s"]),
            "targetProfile": model["targetProfile"], "abi": model["abi"], "isa": model["isa"],
            "backend": model["backend"], "schemaVersions": model["schemaVersions"], "machineOpCatalog": 1,
            "runtime": "linux-core0.start/1", "linkerScriptHash": sha(script), "entrySymbol": entry_symbol,
            "upstream": attest(), "implementation": implementation(), "tools": tools_for_build(),
            "assemblerFlags": AS_ARGS, "linkerFlags": LD_ARGS,
        }
        # Check instructions and *all* directives against MIR before passing bytes to as.
        machine.check("assembly", self.inputs, self.files, None)
        groups = units(self.assembly, model)
        unit_map = {}
        for i, (owner, text) in enumerate(groups):
            name = f"unit{i:04d}"
            self.files[name + ".s"] = text.encode()
            unit_map[name] = owner
        order = ["start.o", *(name + ".o" for name in unit_map)]
        self.inputs["objectOrder"] = order
        identity = build_id(self.inputs)
        start = bounded(HERE / "start.s.in").decode().replace("@BUILD@", identity[7:]).replace("@ENTRY@", entry_symbol)
        self.files["start.s"] = start.encode()
        for name, raw in self.files.items():
            (self.work / name).write_bytes(raw)
        for name in ["module.o", *order]:
            self._invoke("as", [*AS_ARGS, "-o", name, name[:-1] + "s"])
            self.files[name] = bounded(self.work / name)
        objects = {name: sha(self.files[name]) for name in order}
        m = {**self.inputs, "format": MANIFEST, "buildID": identity, "objects": objects, "units": unit_map,
             "intermediates": {"module.o": sha(self.files["module.o"])}}
        self.object_proof = machine.check("object", m, self.files, None)
        self.partition = elf.verify_partition(self.files["module.o"], {n: self.files[n] for n in order if n != "start.o"})
        self.checked_objects = m
        return sha(wire([[name, objects[name]] for name in order]))

    def link(self):
        m = self.checked_objects
        check(m is not None, "MissingEvidence", "validated ET_REL inputs")
        order = m["objectOrder"]
        for name in ["core0.ld", *order]:
            check(bounded(self.work / name) == self.files[name], "IntermediateMismatch", name)
        self._invoke("ld", [*LD_ARGS, *order])
        self.linked_image = bounded(self.work / "image")
        return sha(self.linked_image)

    def validate(self):
        m = self.checked_objects
        check(self.linked_image is not None, "MissingEvidence", "linked image")
        image = bounded(self.work / "image")
        check(image == self.linked_image, "ArtifactHashMismatch", "image after linking")
        objects = {n: self.files[n] for n in m["objectOrder"]}
        m = {**m, "artifactHash": sha(image)}
        proof = elf.verify_link(image, objects, m["entrySymbol"])
        machine.check("elf", m, self.files, image)
        info = elf.inspect_image(image)
        for static in self.mir.model()["statics"]:
            address = info["symbols"][static["symbol"]]["address"]
            check(address % static["alignment"] == 0, "StaticAlignment", static["symbol"])
        self.files["elf-validation.json"] = wire({"image": info, "partition": self.partition, "linked": proof,
                                                   "objectValidation": self.object_proof})
        self.files["disassembly.txt"] = tool(["objdump", "-drw", "-M", "intel", "image"], self.work)
        self.files["readelf.txt"] = tool(["readelf", "-W", "-h", "-l", "-S", "-s", "-r", "image"], self.work)
        for name in ("disassembly.txt", "readelf.txt", "elf-validation.json"):
            (self.work / name).write_bytes(self.files[name])
        self.files["link.map"] = bounded(self.work / "link.map")
        self.manifest = {
            **m, "link": proof, "symbols": info["symbols"],
            "w4ObjectTextHash": sha(elf.File(self.files["module.o"], 1).data(".text"))[7:],
            "intermediates": {n: sha(raw) for n, raw in self.files.items()},
            "validation": dict.fromkeys(("frontend", "sir", "oir", "mir", "assembly", "etRel", "linkedELF", "provenance"), "Accepted"),
        }
        return self.manifest

    def publish(self, output, stages):
        check(self.manifest is not None and stages == self.control.statuses(), "MissingEvidence", "current controller verdicts")
        finished = {s: stages[s] for s in STAGES if s != "publish"}
        check(all(status == "Accepted" for status in finished.values()) and stages["publish"] == "Running",
              "MissingEvidence", "successful native stages and active publication")
        m = {**self.manifest, "stageResults": finished}
        m["validationID"] = validation_id(m)
        for name, digest in m["intermediates"].items():
            check(sha(bounded(self.work / name)) == digest, "IntermediateMismatch", name)
        check(sha(bounded(self.work / "image")) == m["artifactHash"], "ArtifactHashMismatch", "publication")
        publish(Path(output), self.work, m, keep=True, emit=())
        return m


def _verdict(result, stage):
    if result["status"] != "Accepted":
        diag = result["diagnostic"]
        raise Fault(diag["code"], diag, status=result["status"], stage=stage)


def _check_sources(m, files):
    """Re-admit source from retained closure, then verify submitted IR through native validators."""
    from native.backend.api import Backend
    from native.frontend.api import load
    from native.semantic.api import validate
    from w2.artifact import SemanticResult
    from w3.wire import OperationalResult
    from w5.inputs import restore
    from w6.common import parse as parse_evidence
    from w6.ir import read
    from .control import Controller

    packages = parse_evidence(files["sources.json"])
    check(sha(files["sources.json"]) == m["sourceHash"] and wire(packages) == files["sources.json"],
          "ProvenanceMismatch", "source closure")
    with tempfile.TemporaryDirectory(prefix="aura-native-proof-") as folder:
        base = Path(folder)
        src = restore(packages, m["revision"], base)
        front = load(src, mode="native", revision=m["revision"], store=base)
    check((front.project, front.revision, front.root) == (m["project"], m["revision"], m["root"])
          and front.model()["packages"] == packages, "ProvenanceMismatch", "re-admitted pinned closure")
    for stage in ("sir", "oir", "mir"):
        # Domain-separated format digest, canonical encoding and source identity.
        read(files, stage, m)
    _verdict(validate(front, files["module.sir"]), "semantic")
    sir = SemanticResult(front.revision, front.root, m["sirHash"], files["module.sir"])
    oir = OperationalResult(front.revision, front.root, m["sirHash"], m["oirHash"], files["module.oir"])
    with Backend() as backend:
        _verdict(backend.validate("oir", sir, files["module.oir"]), "oir")
        _verdict(backend.validate("mir", oir, files["module.mir"]), "mir")
    mir = parse_evidence(files["module.mir"])
    with Controller() as control:
        _, symbol = hosted(front, mir, control)
    check(symbol == m["entrySymbol"], "ProvenanceMismatch", "hosted entry")
    fields = ("targetProfile", "abi", "isa", "backend", "schemaVersions")
    check(all(m[k] == mir[k] for k in fields), "ProfileMismatch", "native MIR profile")
    return mir


def inspect_release(output, *, expected_build_id=None, expected_revision=None):
    """Offline verification before execution. Recheck *retained* bytes with no Python IR builder."""
    from w1.wire import Failure
    from w6.common import parse as parse_evidence

    output = Path(output)
    folder, sidecar = locations(output)
    snap = Snapshot()
    try:
        check(not folder.is_symlink(), "OutputConflict", str(folder))
        raw = snap.read(sidecar)
        m = parse_evidence(raw)
        check(isinstance(m, dict) and wire(m) == raw and m["format"] == MANIFEST
              and m["compiler"] == PRODUCER, "InvalidManifest", "native canonical W5 manifest")
        check(m["components"] == component_versions() and m["implementation"] == implementation()
              and m["upstream"] == attest() and m["tools"] == tools_for_build(), "ComponentIdentity", "installed native build profile")
        check(m["runtime"] == "linux-core0.start/1" and m["frontend"] == "AURA.NativeFrontend/W8.5"
              and m["machineOpCatalog"] == 1 and m["assemblerFlags"] == AS_ARGS and m["linkerFlags"] == LD_ARGS,
              "ProfileMismatch", "hosted toolchain")
        check(m["buildID"] == build_id(m) and m["validationID"] == validation_id(m),
              "ProvenanceMismatch", "build and validation identities")
        check(expected_build_id is None or m["buildID"] == expected_build_id, "ProvenanceMismatch", "selected BuildID")
        check(expected_revision is None or m["revision"] == expected_revision, "ProvenanceMismatch", "selected RevisionID")
        check(m["stageResults"] == dict.fromkeys(STAGES[:-1], "Accepted") and
              m["validation"] == dict.fromkeys(("frontend", "sir", "oir", "mir", "assembly", "etRel", "linkedELF", "provenance"), "Accepted"),
              "InvalidManifest", "stage verdicts")
        image = snap.read(output)
        check(sha(image) == m["artifactHash"], "ArtifactHashMismatch", "published image")
        order = machine.valid_order(m)
        expected = {"module.sir", "module.oir", "module.mir", "module.s", "module.o", "sources.json", "core0.ld",
                    "link.map", "elf-validation.json", "readelf.txt", "disassembly.txt", *order, *(n[:-1] + "s" for n in order)}
        check(m["intermediates"].keys() == expected, "InvalidManifest", "complete W5 witnesses")
        files = {}
        for name, digest in m["intermediates"].items():
            check(NAME.fullmatch(name), "InvalidManifest", "intermediate name")
            files[name] = snap.read(folder / name)
            check(sha(files[name]) == digest, "IntermediateMismatch", name)
        check(sha(files["core0.ld"]) == m["linkerScriptHash"] == sha(bounded(HERE / "core0.ld")),
              "ProvenanceMismatch", "W5 linker script")
        mir = _check_sources(m, files)
        object_proof = machine.check("object", m, files, None)
        machine.check("elf", m, files, image)
        objects = {n: files[n] for n in order}
        partition = elf.verify_partition(files["module.o"], {n: objects[n] for n in order if n != "start.o"})
        linked = elf.verify_link(image, objects, m["entrySymbol"])
        info = elf.inspect_image(image)
        for static in mir["statics"]:
            check(info["symbols"][static["symbol"]]["address"] % static["alignment"] == 0,
                  "StaticAlignment", static["symbol"])
        check(m["link"] == linked and m["symbols"] == info["symbols"]
              and m["w4ObjectTextHash"] == sha(elf.File(files["module.o"], 1).data(".text"))[7:],
              "ProvenanceMismatch", "linked machine evidence")
        check(files["elf-validation.json"] == wire({"image": info, "partition": partition, "linked": linked,
                                                    "objectValidation": object_proof}),
              "ProvenanceMismatch", "ELF validation evidence")
        snap.confirm()
        return {"status": "Accepted", **{k: m[k] for k in ("buildID", "project", "revision", "root",
                "validationID", "artifactHash")}, "linkedBytes": linked["verifiedBytes"], "elfBytes": len(image)}
    except Failure as exc:
        d = exc.item
        limited = d["code"] in ("ResourceLimit", "ResourceLimitExceeded")
        raise Fault("ResourceLimit" if limited else d["code"], d, stage="validation",
                    status="Unknown" if limited else "Rejected") from exc
    except Issue as exc:
        raise Fault(exc.code, exc.detail, stage="validation", status=exc.status) from exc
    except elf.ElfFault as exc:
        raise Fault(exc.code, exc.detail, stage="elf",
                    status="Unknown" if exc.code in ("ELFLinkEvidence", "ResourceLimit") else "Rejected") from exc
    except (KeyError, TypeError, ValueError, IndexError, StopIteration) as exc:
        raise Fault("InvalidManifest", str(exc), stage="validation") from exc
