"""Compare the canonical logical outputs of two independent native acceptance runs."""
import hashlib
import json
from pathlib import Path
import sys


def compare(left, right):
    first, second = left.read_bytes(), right.read_bytes()
    if first != second:
        raise ValueError(f"logical evidence differs: {left.name} vs {right.name}")
    runs = json.loads(first)
    if set(runs) != {"normal", "timeout", "crash"}:
        raise ValueError("missing acceptance scenarios")
    for label in sorted(runs):
        scenario = runs[label]
        print(f"{label}: {len(scenario['journal'])} journal entries, "
              f"{len(scenario['operations'])} operations; {scenario['replay']}")
    print(f"PASS 13 byte-identical logical evidence: {len(first)} bytes, "
          f"SHA-256 {hashlib.sha256(first).hexdigest()}")


if __name__ == "__main__":
    compare(*(Path(argument) for argument in sys.argv[1:]))
