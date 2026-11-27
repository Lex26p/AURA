"""Atomic content-addressed records in the validator owner's evidence directory."""
import os
from pathlib import Path
import re
import tempfile
from .common import Issue, Snapshot, need, parse, sha, wire


def ident(body):
    return sha(b"aura:w6:evidence:1\0"+wire(body))[7:]


def publish(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(wire(body))
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


def fetch(store, key):
    need(isinstance(key,str) and re.fullmatch("[0-9a-f]{64}",key), "InvalidValidationID", key)
    report = parse(Snapshot().read(Path(store)/"reports"/(key+".json")))
    need(report.pop("validationID",None) == key and ident(report) == key, "DamagedEvidence", key)
    return dict(report, validationID=key)


def save(body, store=None):
    key = ident(body)
    report = dict(body, validationID=key)
    if store:
        publish(Path(store)/"reports"/(key+".json"), report)
        if report["status"] == "Accepted":
            publish(Path(store)/"index"/(report["inputKey"]+".json"), {"validationID":key})
    return report


def reuse(store, input_key):
    if not store or not (Path(store)/"index"/(input_key+".json")).is_file():
        return None
    index = parse(Snapshot().read(Path(store)/"index"/(input_key+".json"), 4096))
    report = fetch(store, index["validationID"])
    need(report.get("inputKey") == input_key and report.get("status") == "Accepted", "StaleEvidence", input_key)
    return report

