"""Publish a complete Linux build using one replaceable pointer per output name."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile

from frontend import Diagnostic


def canonical(model):
    return json.dumps(model, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf8")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def file_hash(path):
    with Path(path).open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream,"sha256").hexdigest()


def destination(path):
    path = Path(path)
    path = path.parent.resolve() / path.name
    archive = Path(__file__).resolve().parents[2] / "archive"
    if path.is_relative_to(archive) or path.resolve().is_relative_to(archive):
        raise Diagnostic("FrozenArchive", str(path), "publish", None)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def locked(directory):
    fd = os.open(directory, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def publish(output, image, manifest, artifacts=None, *, validate=None):
    """A failed rebuild leaves the previous ELF, manifest and IR pointing at one revision."""
    output = destination(output)
    parts = artifacts or {}
    pins = manifest.get("intermediates",{})
    if any(Path(name).name!=name or name in ("",".","..") for name in parts):
        raise Diagnostic("CorruptPublication","invalid artifact name","publish","elf")
    store = output.parent / (output.name + ".artifacts")
    revision = manifest["buildID"].removeprefix("sha256:")
    if len(revision) != 64 or any(c not in "0123456789abcdef" for c in revision):
        raise ValueError("invalid build id")
    links = [(output,store.name+"/current/image"),
             (Path(str(output)+".manifest.json"),store.name+"/current/manifest.json")]
    if artifacts is not None:
        links.append((Path(str(output)+".build"),store.name+"/current/ir"))
    with locked(output.parent):
        for path, target in links:
            if os.path.lexists(path) and (not path.is_symlink() or os.readlink(path) != target):
                raise Diagnostic("OutputConflict", str(path), "publish", "elf")
        if store.is_symlink() or (store.exists() and not (store/".aura-r2").is_file()):
            raise Diagnostic("OutputConflict", str(store), "publish", "elf")
        if not store.exists():
            store.mkdir()
            (store/".aura-r2").touch()
        previous = store/"current"/"manifest.json"
        if previous.exists() and json.loads(previous.read_bytes()).get("format") != manifest["format"]:
            raise Diagnostic("OutputProfileConflict", str(output), "publish", "elf")
        final = store/revision
        with tempfile.TemporaryDirectory(prefix=".transaction-",dir=store) as temp:
            scratch = Path(temp)
            if not final.exists():
                bundle = scratch/"bundle"
                bundle.mkdir()
                shutil.copyfile(image,bundle/"image")
                (bundle/"image").chmod(0o755)
                (bundle/"manifest.json").write_bytes(canonical(manifest))
                if artifacts is not None:
                    ir = bundle/"ir"
                    ir.mkdir()
                    for name,source in parts.items():
                        shutil.copyfile(source,ir/name)
                if validate is not None:
                    validate(bundle)
                os.rename(bundle,final)
            elif validate is not None:
                validate(final)
            if (file_hash(final/"image") != manifest["artifactHash"]
                    or json.loads((final/"manifest.json").read_bytes()) != manifest
                    or any(file_hash(final/"ir"/name) != (pins[name] if name in pins else file_hash(source))
                           for name,source in parts.items())):
                raise Diagnostic("CorruptPublication",str(final),"publish","elf")
            installed = []
            try:
                for path,target in links:
                    if not os.path.lexists(path):
                        path.symlink_to(target,target_is_directory=path.name.endswith(".build"))
                        installed.append(path)
                (scratch/"next").symlink_to(revision,target_is_directory=True)
                os.replace(scratch/"next",store/"current")
            except OSError:
                for path in reversed(installed):
                    path.unlink()
                raise
    return {"status":"Accepted","stage":"publish","lastAccepted":"publish","published":True,
            "elf":str(output),"manifest":str(output)+".manifest.json",
            "buildID":manifest["buildID"],"artifactHash":manifest["artifactHash"],"diagnostics":[]}
