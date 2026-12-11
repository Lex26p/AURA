"""Owner-pinned SH2 component admission. The admitted descriptor is the executable."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat

from frontend import Diagnostic
from publication import canonical, digest


ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT/"manifests/sh2-admission.json"
ROLE = "sh2.module-control/1"
MAX_METADATA = 1024 * 1024
MAX_ELF = 1024 * 1024


def fail(field):
    raise Diagnostic("ComponentAdmission", field, "bootstrap", None)


def bounded(path, limit, field):
    # O_NONBLOCK also permits a controlled rejection when given a FIFO.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                fail(field)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(info.st_size + 1)
                if len(data) != info.st_size:
                    fail(field)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        fail(field)
    return data


def trusted_authority():
    return read_authority(POLICY,"AURA.SH2.SuccessorAdmission/1",ROLE,"AURA.SH2.ModuleProbe/1",
                          b"aura:sh2:admission:1\0")


def read_authority(policy,format_name,role,interface,domain):
    raw = bounded(policy, MAX_METADATA, "ownerPolicy")
    try:
        rule = json.loads(raw)
        if (rule["format"] != format_name or rule["role"] != role or
                rule["interface"] != interface or type(rule["elfBytes"]) is not int or
                not 0 < rule["elfBytes"] <= MAX_ELF):
            fail("ownerPolicy")
        verifier = rule["verifier"]
        report = verifier["result"]
        if (report["status"] != "Accepted" or report["diagnostics"] or report["buildID"] != rule["buildID"] or
                report["artifactHash"] != rule["elfHash"] or verifier["git"] != rule["parent"]["git"]):
            fail("ownerReceipt")
    except (ValueError, KeyError, TypeError):
        fail("ownerPolicy")
    return {**rule, "admissionID":digest(domain + canonical(rule))}


@contextmanager
def admitted_component(path, role=ROLE):
    if role != ROLE:
        fail("role")
    with sealed_component(path,trusted_authority(),".sh2.json") as admitted:
        yield admitted


@contextmanager
def sealed_component(path, authority, descriptor_suffix):
    path = Path(path)
    descriptor_raw = bounded(str(path) + descriptor_suffix, MAX_METADATA, "descriptor")
    try:
        declared = json.loads(descriptor_raw)
    except (ValueError, UnicodeError, RecursionError):
        fail("descriptor")
    if not isinstance(declared, dict) or set(declared) != set(authority) - {"admissionID"}:
        fail("descriptor")
    for field in declared:
        if declared[field] != authority[field]:
            fail(field)
    # The descriptor is a claim. Its contents cannot supply the root of trust.
    if descriptor_raw != canonical({k:v for k,v in authority.items() if k != "admissionID"}) + b"\n":
        fail("descriptor")
    for name, pin in authority["sources"].items():
        if digest(bounded(ROOT/name, MAX_METADATA, "source")) != pin:
            fail("source")
    manifest = bounded(str(path) + ".manifest.json", MAX_METADATA, "manifestHash")
    if digest(manifest) != authority["manifestHash"]:
        fail("manifestHash")
    image = bounded(path, authority["elfBytes"], "elfHash")
    if len(image) != authority["elfBytes"] or digest(image) != authority["elfHash"]:
        fail("elfHash")
    fd = None
    try:
        try:
            fd = os.memfd_create("aura-component", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os,"MFD_EXEC",0))
            os.fchmod(fd, 0o500)
            with os.fdopen(fd, "wb", closefd=False) as copy:
                copy.write(image)
            seals = fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SEAL
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals or digest(os.pread(fd,len(image),0)) != authority["elfHash"]:
                fail("sealedImage")
        except (OSError, ValueError):
            fail("sealedImage")
        yield fd, authority
    finally:
        if fd is not None:
            os.close(fd)
