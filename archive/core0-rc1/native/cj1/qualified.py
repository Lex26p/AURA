"""Select the W8.3-approved W8.2 image and keep its verified bytes sealed."""
import hashlib
import json
import os
import platform
import stat
import struct
import sys


COMPONENT = "cj1-uint-token"
CONTRACT = "AURA.CJ1.UIntToken/1"
WORKER = "evidence/bootstrap/w8.2/worker"
BUILD = "evidence/bootstrap/w8.2-component.json"
DIFFERENTIAL = "evidence/bootstrap/w8.3/validation.json"
INTEGRATION = "evidence/bootstrap/w8.4/integration.json"
BUILD_HASH = "sha256:2fc92d17ccbf6497c98432419afe04b32f568579d6b7c6c611dcb1bb49b1c1b4"
DIFFERENTIAL_HASH = "sha256:d7477af75cf83d70b0b8f96600ebcee09aea392023747e2483003db0b49d028e"
VALIDATION = "sha256:1c9c92544127dde9d546df129c1c0761e0515f5fffe78b9ab2a4ea86c6ded8a6"
SUBJECT = {
    "ComponentID": COMPONENT, "ComponentVersion": "1", "Contract": CONTRACT,
    "SourceRevision": "sha256:f03e38b2290dc1771f80f34d785a215860a3fc62c224c0f443d10c589f9f79da",
    "BuildID": "sha256:8b407a33655219e24b506d6439585bcc2e05206bfb8b924290db5c44fd311328",
    "ObjectHash": "sha256:59c26fc841dcc2ffb19b2174e7ad3710167ce7a78a58a836a7034e66f56e59d1",
    "ELFHash": "sha256:a3d99d93ee45e6cbadde751c5f22cbd9c65de015a6845b75088ec9817fb28284",
    "ValidationID": "sha256:983d9df88782ede534fc5afd10afb1c42a7fd68e19a75bb2ed26804239bcd4ee",
    "ProtocolVersion": 1, "TargetProfile": "linux-x64/1", "ABIProfile": "linux-sysv-amd64.aura/1",
}


class ProviderError(RuntimeError):
    def __init__(self, code, detail):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f"duplicate field {key}")
        fields[key] = value
    return fields


def _file(path, limit):
    # A replaced path may be a pipe or a device. Never block reading it as a candidate.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ProviderError("IdentityMismatch", f"{path.name}: unexpected file type or size")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ProviderError("IdentityMismatch", f"{path.name}: input grew beyond limit")
    return data


def _receipt(root, path, expected_hash):
    raw = _file(root / path, 1 << 20)
    if digest(raw) != expected_hash:
        raise ProviderError("IdentityMismatch", f"{path} SHA-256")
    return json.loads(raw)


def _require_fields(record, expected, location):
    for key, value in expected.items():
        actual = record[key]
        if type(actual) is not type(value) or actual != value:
            raise ProviderError("IdentityMismatch", f"{location}.{key}")


def _load_image(root):
    try:
        registry = json.loads(_file(root / "manifests/migration.json", 1 << 20),
                              object_pairs_hook=_unique_fields)
        _require_fields(registry, {"format": "AURA.BootstrapMigration/1",
                                   "workspaceID": "AURA.ProgrammingLanguage"}, "migration")
        rows = [row for row in registry["components"] if row["ComponentID"] == COMPONENT]
        if len(rows) != 1:
            raise ProviderError("IdentityMismatch", "migration.ComponentID")
        row = rows[0]
        _require_fields(row, {
            "contractVersion": CONTRACT, "nativeArtifactHash": SUBJECT["ELFHash"],
            "activeImplementation": "bootstrap", "currentImplementation": ["tests/cj1.py#integer"],
            "ValidationID": VALIDATION, "nativeBuild": {"path": BUILD, "sha256": BUILD_HASH},
        }, "migration.component")
        if row["migrationStatus"] not in ("DifferentiallyValidated", "Integrated"):
            raise ProviderError("IdentityMismatch", "migration.migrationStatus")
        if row["migrationStatus"] == "Integrated":
            _require_fields(registry, {"stage": "W8.4"}, "migration")
            evidence = row["migrationEvidence"]["integration"]
            _require_fields(evidence, {"path": INTEGRATION}, "migration.integration")
            integration = _receipt(root, INTEGRATION, evidence["sha256"])
            _require_fields(integration, {
                "format": "AURA.W8.4.Integration/1", "kind": "integration", "status": "Accepted",
                "ComponentID": COMPONENT, "contractVersion": CONTRACT, "artifactHash": SUBJECT["ELFHash"],
                "priorValidationID": VALIDATION, "default": "bootstrap",
            }, INTEGRATION)
            ident = integration.pop("validationID")
            canonical = json.dumps(integration, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
            if ident != row["integrationValidationID"] or ident != digest(b"aura:w8.4:integration:1\0" + canonical):
                raise ProviderError("IdentityMismatch", "integration ValidationID")
        else:
            _require_fields(registry, {"stage": "W8.3"}, "migration")
        _require_fields(row["migrationEvidence"]["differential"],
                        {"path": DIFFERENTIAL, "sha256": DIFFERENTIAL_HASH}, "migration.differential")
        build = _receipt(root, BUILD, BUILD_HASH)
        decision = _receipt(root, DIFFERENTIAL, DIFFERENTIAL_HASH)
        _require_fields(build, SUBJECT | {"WorkerPath": WORKER}, BUILD)
        _require_fields(decision, {
            "format": "AURA.W8.3.DifferentialValidation/1", "kind": "differential",
            "status": "Accepted", "validationID": VALIDATION, "ComponentID": COMPONENT,
            "artifactHash": SUBJECT["ELFHash"], "contractVersion": CONTRACT,
        }, DIFFERENTIAL)
        _require_fields(decision["component"], SUBJECT | {"buildReceiptHash": BUILD_HASH}, DIFFERENTIAL)
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ProviderError("IdentityMismatch", f"qualification: {exc}") from exc
    try:
        image = _file(root / WORKER, 1 << 20)
    except OSError as exc:
        raise ProviderError("TransportFailure", f"{WORKER}: {exc.strerror}") from exc
    if digest(image) != SUBJECT["ELFHash"]:
        raise ProviderError("IdentityMismatch", f"{WORKER} SHA-256")
    return image


def open_worker(root, stack):
    """Return (W8.2 host, sealed fd), owned by the caller's ExitStack."""
    if (sys.platform != "linux" or platform.machine() not in ("x86_64", "amd64")
            or struct.calcsize("P") != 8 or sys.byteorder != "little"):
        raise ProviderError("TransportFailure", "requires linux-x64/1")
    image = _load_image(root)
    try:
        import fcntl
        from . import host

        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os, "MFD_EXEC", 0)
        fd = os.memfd_create(COMPONENT, flags)
        # Register cleanup immediately, including partial writes and failed seals.
        stack.callback(os.close, fd)
        remaining = memoryview(image)
        while remaining:
            written = os.write(fd, remaining)
            if written == 0:
                raise OSError("memfd write made no progress")
            remaining = remaining[written:]
        os.fchmod(fd, 0o500)
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals:
            raise ProviderError("IdentityMismatch", "unsealed worker")
        return host, fd
    except (OSError, ImportError, AttributeError) as exc:
        raise ProviderError("TransportFailure", f"sealed worker: {exc}") from exc
