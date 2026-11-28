"""Boundary tests for the actual Core0-produced Core1 executable. Run under Linux."""
import argparse
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "native/core1-compiler"))
import wire


def constant(identifier, number=1):
    return {"id": identifier, "op": "const", "type": "U8", "value": number}


def function(name, ops):
    return {"id": name, "params": [], "result": "U8", "ops": ops, "ret": ops[-1]["id"]}


ENTRY = "demo.main"
COMPILER = ROOT / "build/core1/compiler/core1c"


class NativeFrameTests(unittest.TestCase):
    def analyze(self, types, functions, error=None):
        result = wire.analyze(COMPILER, types, functions, ENTRY)
        if error is None:
            self.assertEqual(result["status"], "Accepted", result)
        else:
            self.assertEqual((result["status"], result["code"]), ("Rejected", error))
        return result

    def test_declared_type_and_variant_limits(self):
        functions = [function(ENTRY, [constant("x")])]
        types = [{"id": f"m.Type{i}", "version": 1,
                  "variants": [{"id": f"V{v}", "payload": "Unit"} for v in range(4)]}
                 for i in range(16)]
        self.analyze(types, functions)
        self.analyze(types + [dict(types[0], id="m.More")], functions, "ResourceLimit")
        types[-1]["variants"].append({"id": "Last", "payload": "Unit"})
        self.analyze(types, functions, "ResourceLimit")

    def test_functions_and_operations(self):
        names = [ENTRY, *(f"demo.f{i}" for i in range(31))]
        functions = [function(name, [constant("x")]) for name in names]
        self.analyze([], functions)
        self.analyze([], functions + [function("demo.last", [constant("x")])], "ResourceLimit")
        ops = [constant(f"v{i}") for i in range(128)]
        self.analyze([], [function(ENTRY, ops)])
        self.analyze([], [function(ENTRY, ops + [constant("last")])], "ResourceLimit")

    def test_arms_and_nominal_tags(self):
        # Lexical rank is independent of declaration order. Two separate matches
        # cover exactly 128 arms; coverage marks must be scoped to each match.
        type_ref = {"sum": "demo.Sum", "version": 2}
        variants = [{"id": f"v{i:02}", "payload": "Unit"} for i in reversed(range(64))]
        types = [{"id": "demo.Sum", "version": 2, "variants": variants}]
        arms = [{"variant": v["id"], "yield": "const", "value": 7} for v in variants]
        ops = []
        for number in ("0", "1"):
            ops.append({"id": "s"+number, "op": "construct", "type": type_ref,
                        "variant": "v17", "value": None})
            ops.append({"id": "m"+number, "op": "match", "value": "s"+number, "type": type_ref,
                        "result": "U8", "arms": deepcopy(arms)})
        result = self.analyze(types, [function(ENTRY, ops)])
        expected = list(reversed(range(64)))
        self.assertEqual([v["tag"] for v in result["types"][0]["variants"]], expected)
        for op in result["functions"][0]["ops"]:
            if op["lower"] == "pack":
                self.assertEqual((op["tag"], op["payloadType"]), (17, "Unit"))
            else:
                self.assertEqual([a["tag"] for a in op["arms"]], expected)
        ops[-1]["arms"].append(arms[0])
        self.analyze(types, [function(ENTRY, ops)], "ResourceLimit")

    def test_value_slots_are_scoped_and_bounded(self):
        # Missing inputs still occupy frame slots during encoding. 128 SSA
        # definitions + 33 distinct missing inputs exceeds the transport budget.
        ops = [{"id": f"v{i}", "op": "add", "type": "U8", "left": f"u{i % 33}",
                "right": f"u{i % 33}", "overflow": 0} for i in range(128)]
        self.analyze([], [function(ENTRY, ops)], "ResourceLimit")
        for op in ops:
            op["left"] = op["right"] = "missing"
        self.analyze([], [function(ENTRY, ops)], "UnknownValue")
        self.analyze([], [function(ENTRY, [constant("x"), constant("x")])], "DuplicateDefinition")
        e = function(ENTRY, [constant("x")])
        f = function("demo.other", [constant("y")])
        f["ret"] = "x"
        self.analyze([], [e, f], "UnknownValue")

    def test_raw_caller_cannot_seed_workspace(self):
        codec = wire.Codec([], [function(ENTRY, [constant("x")])], ENTRY)
        baseline = self.analyze([], [function(ENTRY, [constant("x")])])
        for plane in ("VTAG", "TAG", "LOWER", "PAY", "ATAG", "APAY", "ACTION",
                      "LOCAL", "LVER", "OWNER", "MOVED", "SEEN", "VCOUNT"):
            codec.words[wire.PLANES[plane]+1] = 0xffffffff
        codec.words[8:11] = [3, 4, 99]
        run = subprocess.run([COMPILER], input=wire.FRAME.pack(*codec.words), capture_output=True)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(codec.decode(wire.FRAME.unpack(run.stdout), run.returncode), baseline)
        # The native compiler also protects its loops when the codec is bypassed.
        for index, limit in enumerate((16, 64, 32, 128, 128)):
            words = list(codec.words)
            words[index] = limit+1
            run = subprocess.run([COMPILER], input=wire.FRAME.pack(*words), capture_output=True)
            self.assertEqual(run.returncode, 1)
            self.assertEqual(wire.FRAME.unpack(run.stdout)[8], 1)
        for size in (wire.FRAME.size-1, wire.FRAME.size+1):
            run = subprocess.run([COMPILER], input=bytes(size), capture_output=True)
            self.assertEqual((run.returncode, run.stdout), (64, b""))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=COMPILER)
    args = parser.parse_args()
    COMPILER = args.compiler.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
