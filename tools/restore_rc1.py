"""Verify RC1 or restore missing, hash-pinned files into the current checkout."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_SHA = "b37c635bfa42d2e21dbfc25d8b82badcff6bf42b27ce5a3bd8d16a017363d793"
INVENTORY_SHA = "e34e29902ed9711a04f5f624c66d53c802ffa9dc7ff872c16b522b95f908c0dd"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs(root):
    folder = root / "w7/release"
    archive = folder / "AURA-Core0-RC1.tar.gz"
    catalog = (folder / "RELEASE.json").read_bytes()
    if sha(archive.read_bytes()) != ARCHIVE_SHA or sha(catalog) != INVENTORY_SHA:
        raise ValueError("RC1 archive or inventory hash differs from the approved release")
    return archive, json.loads(catalog)


def target(root, name):
    path = root / name
    if not path.resolve().is_relative_to(root) or path.resolve() != path:
        raise ValueError(f"Unexpected redirected path: {name}")
    return path


def publish(path, data, executable):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stage = Path(stream.name)
    try:
        stage.write_bytes(data)
        stage.chmod(0o755 if executable else 0o644)
        try:
            # Windows rename and POSIX link both refuse to replace an existing name.
            if os.name == "nt":
                os.rename(stage, path)
            else:
                os.link(stage, path)
        except FileExistsError:
            if path.is_symlink() or path.read_bytes() != data:
                raise ValueError(f"Concurrent change: {path}")
    finally:
        stage.unlink(missing_ok=True)


def check_or_restore(root, archive, manifest, names, restore):
    missing = defaultdict(list)
    for name in names:
        path = target(root, name)
        expected = manifest["files"][name]
        if not path.exists():
            missing[expected].append(name)
        elif "sha256:" + sha(path.read_bytes()) != expected:
            raise ValueError(f"Existing file differs; left untouched: {name}")
    count = sum(map(len, missing.values()))
    if restore and count:
        executable = set(manifest["executable"])
        with tarfile.open(archive, "r|gz") as tar:
            for member in tar:
                if not member.isreg():
                    continue
                rel = member.name.removeprefix(manifest["name"] + "/")
                digest = manifest["files"].get(rel)
                if digest not in missing:
                    continue
                data = tar.extractfile(member).read()
                if "sha256:" + sha(data) != digest:
                    raise ValueError(f"Wrong archive payload: {rel}")
                # Aliases in tar can share one payload; workspace files stay independent.
                for name in missing.pop(digest):
                    publish(target(root, name), data, name in executable)
                if not missing:
                    break
        if missing:
            raise ValueError("Missing archive payload")
    return {"listed":len(names), "missing":sum(map(len, missing.values())),
            "restored":count if restore else 0}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--restore-missing", action="store_true", help="fill only absent RC1 files")
    args = cli.parse_args()
    archive, manifest = inputs(ROOT)
    result = check_or_restore(ROOT, archive, manifest, manifest["files"], args.restore_missing)
    print(json.dumps(result))
    return 2 if result["missing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
