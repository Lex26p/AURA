"""Compare complete canonical public ADF reports from independently executed native suites."""
import argparse
import hashlib
from pathlib import Path


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory",type=Path)
    directory=cli.parse_args().directory
    for name in ("data","ai"):
        left=(directory/(name+"-windows.json")).read_bytes()
        right=(directory/(name+"-linux.json")).read_bytes()
        if not left or left!=right:
            raise SystemExit(name+" report differs across Windows and Linux")
        print(f"PASS 16 {name}: {len(left)} identical bytes, SHA-256 {hashlib.sha256(left).hexdigest()}")


if __name__=="__main__":
    main()
