"""Bind a pinned W0 selection to the qualified W8.5–W8.7 component interfaces."""
from contextlib import ExitStack
import json

from native.backend.api import Backend
from native.cj1.qualified import SUBJECT
from native.frontend.api import native
from native.semantic.api import Session
from w1.wire import Failure, Where
from w3.wire import OperationalResult
from w5.elf import ElfFault
from w5.support import Fault


class Stages:
    """One compilation's immutable artifact handles. Scheduling belongs to the Core0 driver."""

    def __init__(self, pin):
        self.pin = pin
        self.stats = {"frontend": {}, "semantic": {}, "backend": {}}
        self._handles = {}
        self._resources = ExitStack()
        self._backend = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._resources.close()

    @property
    def versions(self):
        images = {name: info["image"] for name, info in self.stats.items() if "image" in info}
        if "frontend" in images:
            images["integer"] = SUBJECT["ELFHash"]
        if "backend" in images:
            images["oir"] = images["mir"] = images["backend"]
        return images

    def _require(self, name, handle):
        if handle is None or self._handles.get(name) is not handle:
            raise Failure("SnapshotMismatch", "handoff", Where(getattr(handle, "revision", None)),
                          "expected this compilation's accepted " + name + " handle")

    def frontend(self):
        result = native(self.pin, self.stats["frontend"])
        self._handles["frontend"] = result
        return result

    def semantic(self, front):
        self._require("frontend", front)
        # The immutable W1 payload includes the complete selected closure and its OriginMap.
        # W8.6 captures that payload, plans and checks the SIR inside its registered image.
        with Session(stats=self.stats["semantic"]) as session:
            result = session.result(front)
        self._handles["sir"] = result
        return result

    def _backend_for(self, sir):
        self._require("sir", sir)
        if self._backend is None:
            self._backend = self._resources.enter_context(Backend(stats=self.stats["backend"]))
        return self._backend

    def oir(self, sir):
        result = self._backend_for(sir).oir(sir)
        self._handles["oir"] = result
        return result

    def reuse_oir(self, sir, raw):
        backend = self._backend_for(sir)
        if type(raw) is not bytes:
            raise Failure("InvalidOIR", "validation", Where(sir.revision), "immutable OIR/1 bytes required")
        verdict = backend.validate("oir", sir, raw)
        if verdict["status"] != "Accepted":
            diagnostic = verdict["diagnostic"]
            raise Fault(diagnostic["code"], diagnostic, stage=diagnostic["stage"], status=verdict["status"])
        # The native validator has established the digest, upstream identity and all
        # lowering obligations. Retain exactly the bytes it inspected.
        result = OperationalResult(sir.revision, sir.root, sir.sir_hash, json.loads(raw)["oirHash"], raw)
        self._handles["oir"] = result
        return result

    def mir(self, oir):
        self._require("oir", oir)
        result = self._backend.mir(oir)
        self._handles["mir"] = result
        return result

    def assembly(self, mir):
        self._require("mir", mir)
        return self._backend.assembly(mir)


def normalize_error(exc, stage, front=None):
    """Carry existing component codes and locations into a driver-stage diagnostic."""
    if callable(getattr(exc, "report", None)):
        report = exc.report()
        diagnostic = dict(report["diagnostic"])
        status = report["status"]
        nested = diagnostic.get("detail")
        if isinstance(nested, dict) and nested.get("code") == diagnostic["code"]:
            diagnostic = {**nested, "stage": diagnostic.get("stage") or nested.get("stage")}
    else:
        status = getattr(exc, "status", "Unknown")
        code = getattr(exc, "code", type(exc).__name__)
        diagnostic = {"code": code, "detail": getattr(exc, "detail", str(exc))}
        if isinstance(exc, ElfFault):
            # Preserve W5's classification of malformed ELF versus unavailable evidence.
            status = "Unknown" if code in ("ELFLinkEvidence", "ResourceLimit") else "Rejected"
    if isinstance(exc, (MemoryError, RecursionError, TimeoutError)):
        diagnostic["code"] = "ResourceLimit"
    if diagnostic["code"] in ("ResourceLimitExceeded", "Timeout"):
        diagnostic["componentCode"] = diagnostic["code"]
        diagnostic["code"] = "ResourceLimit"
    if diagnostic["code"] == "ResourceLimit":
        status = "Unknown"
    if diagnostic.get("stage") is not None:
        diagnostic["componentStage"] = diagnostic["stage"]
    diagnostic["stage"] = stage
    if front is not None:
        diagnostic["project"] = front.project
        if not diagnostic.get("revision"):
            diagnostic["revision"] = front.revision
    return status, diagnostic
