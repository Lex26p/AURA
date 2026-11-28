"""Recreate the W5 handoff from the OIR digest admitted in W3."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from w3.wire import read_oir
from w4.api import build, verify_lowering
from w4.codegen import emit, validate_artifact
from w4.wire import read_mir

OIR = ROOT / "w3/examples/relay.oir"
PIN = "sha256:040ddd40304ebe2201225ae2aed7bc64001a26238ce49913eb9a6f6a4460e289"
HERE = Path(__file__).resolve().parent


def main():
    source = read_oir(OIR)
    result = build(source, expected_oir_hash=PIN)
    mir = HERE / "relay.mir"
    mir.write_bytes(result.export_result())
    model = read_mir(mir)
    proof = verify_lowering(source, model, expected_oir_hash=PIN)
    if proof["status"] != "Accepted":
        raise ValueError(proof)
    asm = HERE / "relay.s"
    asm.write_bytes(emit(result).encode())
    listing = HERE / "relay.disasm.txt"
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory) / "relay.o"
        subprocess.run(["as", "-L", "--64", "-o", obj, asm], check=True)
        decoded = validate_artifact(obj.read_bytes(), result)
        if decoded["status"] != "Accepted":
            raise ValueError(decoded)
        disasm = subprocess.check_output(["objdump", "-drw", "-Mintel", "-j", ".text", obj.name], cwd=directory)
        listing.write_bytes(disasm)
    spans = []
    for line in disasm.decode().splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s", line)
        if match:
            spans.append((int(match[1], 16), len(bytes.fromhex(match[2]))))
    instructions = [n for f in model["functions"] for b in f["blocks"] for n in b["instructions"]]
    origins = [{"offset": offset, "bytes": length, "mirNode": n["id"], "origin": n["origin"]}
               for (offset, length), n in zip(spans, instructions, strict=True)]
    if sum(row["bytes"] for row in origins) != decoded["textBytes"]:
        raise ValueError("decoded instruction spans differ from .text")
    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {
        "format": "AURA.W4.artifacts/1", "project": model["project"], "revision": result.revision,
        "snapshotRoot": result.root, "sirHash": model["sirHash"], "oirHash": PIN, "mirHash": result.mir_hash,
        "targetProfile": model["targetProfile"], "isa": model["isa"], "abi": model["abi"], "backend": model["backend"],
        "filesSHA256": {p.relative_to(ROOT).as_posix(): digest(p) for p in (OIR, mir, asm, listing)},
        "lowering": proof["status"], "decodedObject": {k:v for k,v in decoded.items() if k != "fragment"},
        "instructionOrigins": origins, "symbolDefinitions": model["symbols"], "relocations": model["relocations"],
    }
    (HERE / "artifacts.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2)+"\n",encoding="utf8")
    print(result.mir_hash, len(origins), "instructions", decoded["textBytes"], "bytes")


if __name__ == "__main__":
    main()
