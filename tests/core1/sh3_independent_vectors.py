"""Compare the admitted ELF with a byte-level reference across all short declaration pairs."""
import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "native/core1-compiler"))
from sh3_admission import admitted_component

OUTCOMES = ("Accepted", "Shape", "Content", "DuplicateDefinition")
EXPECTED_COUNTS = {"Accepted": 26, "Shape": 240, "Content": 170, "DuplicateDefinition": 140}
EXPECTED_STREAM = "ad51227cc6f40cca192406bf73483bc36af5c6b0b26265d4a4ebda38a79a82b1"


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def name(key):
    return struct.pack("<Q48s", len(key), key.encode("ascii"))


def request_frame(module, context, declarations):
    request = words(1397248817, 1, 16, len(context), len(declarations)) + name(module)
    for kind, key in context:
        request += words(kind) + name(key)
    for kind, key, phase in declarations:
        request += words(kind, phase) + name(key)
    return request + words(1397248819)


def expected_reply(module, context, declarations):
    reply = words(1397248818, 1) + name(module)
    seen = set(context)
    for index, (kind, key, phase) in enumerate(declarations):
        if phase == 1:
            status, at = 1, index
            break
        if (kind, key) in seen:
            status, at = 3, index
            break
        if phase == 2:
            status, at = 2, index
            break
        seen.add((kind, key))
        reply += words(1397248821, kind, index, index) + name(key)
    else:
        status, at = 0, (1 << 64) - 1
    return OUTCOMES[status], reply + words(1397248820, status, at)


def check_vectors(component):
    counts = Counter()
    stream_hash = sha256()
    module = "PairTrial"
    key_pairs = [("Item", "item"), ("Item", "Items"), ("M"*47+"A", "M"*47+"B"), ("A", "a")]
    with admitted_component(component) as (descriptor, authority):
        for mask, keys in enumerate(key_pairs):
            context = [(kind, keys[0]) for kind in (0, 1) if mask & (1 << kind)]
            candidates = tuple(product(range(2), keys, range(3)))
            for declarations in product(candidates, repeat=2):
                request = request_frame(module, context, declarations)
                status, expected = expected_reply(module, context, declarations)
                child = subprocess.run([f"/proc/self/fd/{descriptor}"], pass_fds=(descriptor,),
                                       env={}, cwd="/", input=request, capture_output=True, timeout=5)
                if child.returncode != 0 or child.stderr or child.stdout != expected:
                    raise AssertionError((context, declarations, status, child.returncode,
                                          child.stderr, expected.hex(), child.stdout.hex()))
                counts[status] += 1
                stream_hash.update(request)
                stream_hash.update(child.stdout)
    observed_stream = stream_hash.hexdigest()
    if counts != EXPECTED_COUNTS or observed_stream != EXPECTED_STREAM:
        raise AssertionError((counts, observed_stream))
    return {"format": "AURA.SH3.IndependentVectors/1", "status": "Accepted", "matched": sum(counts.values()),
            "expected": EXPECTED_COUNTS, "actual": dict(counts), "streamSHA256": observed_stream,
            "expectedStreamSHA256": EXPECTED_STREAM, "admissionID": authority["admissionID"],
            "elfHash": authority["elfHash"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = check_vectors(args.component.absolute())
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("SH3 independent byte-level reference matched all 576 native replies.")
