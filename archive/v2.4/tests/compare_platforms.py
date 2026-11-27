"""Compare canonical public business evidence from native Windows and Linux executions."""
import argparse
import hashlib
import json
from pathlib import Path

def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path)
    directory = cli.parse_args().directory
    left = (directory / "cases-windows.json").read_bytes()
    right = (directory / "cases-linux.json").read_bytes()
    if left != right:
        raise ValueError("native case histories, resulting state or archive chain differ")
    if set(json.loads(left)) != {"archive", "bounded-release", "grant-revoked"}:
        raise ValueError("incomplete business report")
    print(f"PASS 16 Windows/Linux identical canonical business evidence: {len(left)} bytes, SHA-256 {hashlib.sha256(left).hexdigest()}")

if __name__ == "__main__":
    main()
