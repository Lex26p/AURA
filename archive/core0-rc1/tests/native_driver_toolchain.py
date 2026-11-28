"""Focused W8.8 checks on actual MIR, GNU objects and linked bytes in disposable directories."""
from contextlib import ExitStack
from pathlib import Path
import argparse
import json
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.driver.cli import arguments
from native.driver.control import Controller
from native.driver.pipeline import Inputs, build_native
from native.driver.toolchain import Toolchain, inspect_release, validation_id
from native.frontend.api import load
from w2.artifact import SemanticResult
from w3.wire import OperationalResult
from w4.wire import MachineResult
from w5 import elf
from w5.publish import locations
from w5.support import Fault, bounded, parse, sha, wire
from w6.common import Issue


def corrupt_text(raw, kind):
    parsed = elf.File(raw, kind)
    offset = parsed.sections[".text"].offset
    data = bytearray(raw)
    data[offset] ^= 1
    return bytes(data)


def rejected(rows, title, action, allowed):
    try:
        action()
    except (Fault, Issue, elf.ElfFault) as exc:
        assert getattr(exc, "status", "Rejected") == "Rejected" and exc.code in allowed, (title, exc)
        rows.append({"case": title, "status": "Rejected", "code": exc.code, "detail": exc.detail})
    else:
        raise AssertionError(title + " accepted corrupt bytes")


def trials():
    rows = []
    with tempfile.TemporaryDirectory(prefix="aura-w88-transport-") as temp, ExitStack() as stack:
        base = Path(temp)
        source = ROOT / "w5/examples/F-modules.cj1"
        output = base / "app"
        args = arguments(["build", str(source), "--compiler", "native"])
        built = build_native(Inputs(args, stack), output)
        assert built["status"] == "Accepted", built
        assert inspect_release(output, expected_build_id=built["buildID"])["status"] == "Accepted"
        rows.append({"case": "unchanged native release", "status": "Accepted"})
        folder, sidecar = locations(output)
        original = bounded(sidecar)
        m = parse(original)
        front = load(source, mode="native")
        sir = SemanticResult(front.revision, front.root, m["sirHash"], bounded(folder / "module.sir"))
        oir = OperationalResult(front.revision, front.root, m["sirHash"], m["oirHash"], bounded(folder / "module.oir"))
        mir = MachineResult(front.revision, front.root, m["oirHash"], m["mirHash"], bounded(folder / "module.mir"))
        assembly = bounded(folder / "module.s").decode()
        work = base / "private"
        work.mkdir()
        control = stack.enter_context(Controller())
        def adapter(text):
            return Toolchain(work, front, sir, oir, mir, text, m["components"], control)
        bad_asm = assembly.replace("push rbp", "push rbx", 1)
        assert assembly != bad_asm
        rejected(rows, "changed assembly register before as", adapter(bad_asm).assemble,
                 {"AssemblyInstruction", "MachineABI"})
        assert not (work / "module.o").exists()

        port = adapter(assembly)
        port.assemble()
        unit = m["objectOrder"][1]
        path = work / unit
        path.write_bytes(corrupt_text(bounded(path), 1))
        rejected(rows, "changed validated object before ld", port.link, {"IntermediateMismatch"})
        assert not (work / "image").exists()

        for title, file, kind, allowed in (
            ("changed ET_REL code with recomputed hashes", folder / unit, 1, {"MachineOperand"}),
            ("changed linked code with recomputed hashes", output, 2, {"MachineLinkedBytes"}),
        ):
            old = bounded(file)
            corrupt = corrupt_text(old, kind)
            file.write_bytes(corrupt)
            manifest = parse(original)
            if kind == 1:
                manifest["objects"][unit] = manifest["intermediates"][unit] = sha(corrupt)
            else:
                manifest["artifactHash"] = sha(corrupt)
            manifest["validationID"] = validation_id(manifest)
            sidecar.write_bytes(wire(manifest))
            rejected(rows, title, lambda: inspect_release(output), allowed)
            file.write_bytes(old)
            sidecar.write_bytes(original)
    return {"status": "Accepted", "cases": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path)
    options = parser.parse_args()
    result = trials()
    report = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if options.evidence:
        options.evidence.write_text(report, encoding="utf8")
    print(report)
