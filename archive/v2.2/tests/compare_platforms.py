"""Compare business evidence from independent native Windows and Linux runs."""
import argparse
import hashlib
import json
from pathlib import Path


def compare(directory, stem, required):
    left = (directory / f"{stem}-windows.json").read_bytes()
    right = (directory / f"{stem}-linux.json").read_bytes()
    if left != right:
        raise ValueError(f"native {stem} reports differ")
    if not required <= set(json.loads(left)):
        raise ValueError(f"incomplete {stem} evidence")
    print(f"{stem}: {len(left)} identical bytes, SHA-256 {hashlib.sha256(left).hexdigest()}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path)
    directory = cli.parse_args().evidence
    compare(directory, "business", {"refusal", "cancel", "revoke", "lost", "lost-revoked", "absent",
                                   "repair", "before-commit", "after-commit", "mixed", "exhausted", "unknown-release"})
    compare(directory, "author", {"create", "fixture", "orders", "stock"})
    print("PASS 15 native Windows/Linux business parity")
