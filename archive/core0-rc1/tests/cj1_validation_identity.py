"""Bind a W8.3 campaign to the release selected by the registry and qualified in W8.2."""
import ast
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from check_migration import require, verify_native_build

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CHECKPOINT = "e3a826c521bf6d0fc9f3441b34e191002bdf87b6"
COMPONENT = "cj1-uint-token"
REGISTRY = "manifests/migration.json"
TARGET = "evidence/bootstrap/w8.2/worker"
SOURCE = "native/cj1/uint-token.cj1"
CALLBACK = "tests/cj1.py"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def anchored(path):
    return subprocess.check_output(["git", "show", CHECKPOINT + ":" + path], cwd=ROOT)


def entry(registry):
    row, = [r for r in registry["components"] if r["ComponentID"] == COMPONENT]
    return row


def identify():
    """Cross-check the current selection, historical scope, source, build receipt and image."""
    old = entry(json.loads(anchored(REGISTRY)))
    current = entry(json.loads((ROOT / REGISTRY).read_bytes()))
    for field in ("nativeBuild", "contractVersion", "nativeArtifactHash", "currentImplementation"):
        require(current[field] == old[field], "selection changed: " + field)
    require(current["activeImplementation"] == "bootstrap", "unexpected bootstrap route")
    require(current["migrationStatus"] in ("AURABuilt", "DifferentiallyValidated"), "migration state")
    release = json.loads((ROOT / old["nativeBuild"]["path"]).read_bytes())
    require(verify_native_build(old) == release["ELFHash"], "W8.2 receipt chain")
    require(release["WorkerPath"] == TARGET and release["ComponentID"] == COMPONENT and
            release["ProtocolVersion"] == 1 and release["Contract"] == "AURA.CJ1.UIntToken/1",
            "published worker identity")
    source_bytes = (ROOT / SOURCE).read_bytes()
    source = json.loads(source_bytes)
    build = json.loads((ROOT / "evidence/bootstrap/w8.2/hosted.manifest.json").read_bytes())
    require(source["revisionID"] == release["SourceRevision"] == build["revision"] and
            source["revision"]["root"] == release["SnapshotRoot"] == build["root"] and
            release["BuildID"] == build["buildID"] and release["ValidationID"] == old["ValidationID"],
            "revision/build/qualification mismatch")
    raw = (ROOT / CALLBACK).read_bytes()
    require(raw == anchored(CALLBACK) and sha(source_bytes) == release["SourceHashes"][SOURCE],
            "selected parser source differs")
    fn, = [n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == "integer"]
    fn_bytes = b"".join(raw.splitlines(keepends=True)[fn.lineno - 1:fn.end_lineno])
    identity = {name: release[name] for name in ("ComponentID", "ComponentVersion", "Contract",
                "SourceRevision", "SnapshotRoot", "BuildID", "ELFHash", "ObjectHash", "ValidationID",
                "ProtocolVersion", "CompilerFreezeID", "TargetProfile", "ABIProfile")}
    identity.update(pythonFileHash=sha(raw), pythonFunctionHash=sha(fn_bytes), auraSourceHash=sha(source_bytes),
                    buildReceiptHash=old["nativeBuild"]["sha256"], checkpoint=CHECKPOINT)
    return identity


class SelectedWorker:
    def __init__(self, identity, fd):
        self.identity = identity
        self.fd = fd

    def exchange(self, frame):
        from native.cj1.host import _exchange
        return _exchange([f"/proc/self/fd/{self.fd}"], frame, pass_fds=(self.fd,)) | self.identity


@contextmanager
def verified_worker():
    """Reuse only immutable image bytes; every exchange starts and reaps a new process."""
    import fcntl
    identity = identify()
    image = (ROOT / TARGET).read_bytes()
    require(sha(image) == identity["ELFHash"], "selected image changed after verification")
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os, "MFD_EXEC", 0)
    fd = os.memfd_create(COMPONENT, flags)
    try:
        pending = memoryview(image)
        while pending:
            pending = pending[os.write(fd, pending):]
        os.fchmod(fd, 0o500)
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals == seals, "image was not sealed")
        yield SelectedWorker(identity, fd)
    finally:
        os.close(fd)


if __name__ == "__main__":
    print(json.dumps(identify(), indent=2))
