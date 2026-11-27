"""Exhaust every ordered U8 operand pair through native Core0 functions.

Run in the project root on Ubuntu: python3 -B -m w4.tests.u8_pairs
"""
import argparse
import hashlib
import json
import platform
from pathlib import Path
from tempfile import TemporaryDirectory

from w1.frontend import load
from w2.semantic import compile_result
from w3.api import build as operational_build
from w4.api import build
from w4.codegen import emit
from w4.tests.native import Library, PTR, U8, U32, isolated


ROOT = Path(__file__).resolve().parents[2]
SOURCE = "w2/examples/numeric.cj1"


def observe(library):
    add = library.fn("test.u8.add.checked", U32, [U8, U8])
    multiply = library.fn("test.u8.mul.checked", U32, [U8, U8])
    subtract = library.fn("test.u8.sub.checked", None, [PTR, U8, U8])
    digests = {op: hashlib.sha256() for op in ("add", "mul", "sub")}
    errors = dict.fromkeys(digests, 0)
    slot = (U32 * 2)()
    for a in range(256):
        for b in range(256):
            for op, exact, fn in (("add", a + b, add), ("mul", a * b, multiply)):
                expected = exact if exact < 256 else 256
                value = fn(a, b)
                if value != expected:
                    raise AssertionError(f"{op}({a}, {b}) EAX={value}, expected {expected}")
                digests[op].update(value.to_bytes(4, "little"))
                errors[op] += int(exact >= 256)

            # Poison both words before every call so a partial store cannot pass.
            slot[0] = slot[1] = 0xA5A5A5A5
            subtract(slot, a, b)
            expected = (2, 0) if a < b else (0, a - b)
            if tuple(slot) != expected:
                raise AssertionError(f"sub({a}, {b}) returned {tuple(slot)}, expected {expected}")
            digests["sub"].update(bytes(slot))
            errors["sub"] += int(a < b)
    pairs = 256 ** 2
    return {
        "orderedPairs": pairs,
        "nativeCalls": len(digests) * pairs,
        "operations": {
            op: {"ok": pairs - errors[op], "errors": errors[op], "rawResultsSHA256": digest.hexdigest()}
            for op, digest in digests.items()
        },
    }


def qualify():
    path = ROOT / SOURCE
    canonical = path.read_bytes()
    revision = json.loads(canonical)["revisionID"]
    oir = operational_build(compile_result(load(path, revision=revision)))
    mir = build(oir)
    assembly = emit(mir)
    with TemporaryDirectory(prefix="aura-w4-u8-pairs-") as folder:
        library = Library(folder, "numeric", assembly, mir.model())
        observations = isolated(lambda: observe(library))
    return {
        "status": "Accepted",
        "distro": platform.freedesktop_os_release()["PRETTY_NAME"],
        "architecture": platform.machine(),
        "source": SOURCE,
        "sourceSHA256": hashlib.sha256(canonical).hexdigest(),
        "revision": revision,
        "oirHash": oir.oir_hash,
        "mirHash": mir.mir_hash,
        "assemblySHA256": hashlib.sha256(assembly.encode()).hexdigest(),
        "order": "a=0..255, then b=0..255; little-endian bytes per operation",
        **observations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = json.dumps(qualify(), indent=2) + "\n"
    if args.report:
        args.report.write_text(result, encoding="utf-8")
    print(result, end="")


if __name__ == "__main__":
    main()
