"""Compare independently generated Windows and Linux service and authoring reports."""
import argparse
import hashlib
import json
from pathlib import Path


def compare(left, right, keys):
    original = left.read_bytes()
    if original != right.read_bytes():
        raise ValueError(f"logical reports differ: {left} and {right}")
    if set(json.loads(original)) != keys:
        raise ValueError(f"unexpected scenarios in {left}")
    print(f"{left.name} = {right.name}: {len(original)} bytes, SHA-256 {hashlib.sha256(original).hexdigest()}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    directory = cli.parse_args().evidence
    compare(directory / "logical-windows.json", directory / "logical-linux.json",
            {"online", "queued", "receipt", "absent"})
    compare(directory / "author-windows.json", directory / "author-linux.json",
            {"candidates", "R1", "R2", "upgrade", "stale", "signals", "chain"})
    print("PASS 15 native Windows x64 and Linux x64 logical parity")
