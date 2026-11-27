"""W8.4 selection for the existing CJ1 parse_int callback. Configuration v1."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time

from .qualified import COMPONENT, CONTRACT, SUBJECT, VALIDATION, ProviderError, digest, open_worker

ROOT = Path(__file__).resolve().parents[2]
LOG_FORMAT = "AURA.CJ1.Comparison/1"
LOG_PREFIX = re.compile(rb'^\{"Format":"AURA\.CJ1\.Comparison/1","ComparisonID":"sha256:[0-9a-f]{64}",'
                        rb'"ComponentID":"cj1-uint-token",')


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


@contextmanager
def _locked(handle):
    if sys.platform != "linux":
        yield
        return
    import fcntl
    deadline = time.monotonic() + 5
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError("comparison log is busy")
            time.sleep(0.01)
    try:
        yield
    finally:
        fcntl.flock(handle, fcntl.LOCK_UN)


def _open_log(path):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("comparison log must be a regular file")
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags, 0o600)
    handle = os.fdopen(fd, "r+b", buffering=0)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("comparison log must be a regular file")
        with _locked(handle):
            if handle.seek(0, os.SEEK_END):
                handle.seek(0)
                # Inspect a constant-size header even for a very large counterexample.
                if not LOG_PREFIX.match(handle.read(192)):
                    raise ValueError("existing file is not a CJ1 comparison log")
                handle.seek(-1, os.SEEK_END)
                if handle.read(1) != b"\n":
                    raise ValueError("incomplete comparison log")
        return handle
    except BaseException:
        handle.close()
        raise


@contextmanager
def _journal(path):
    if path is None:
        raise ProviderError("InvalidConfiguration", "compare requires a comparison log")
    try:
        handle = _open_log(path)
    except (ValueError, TypeError, OSError) as exc:
        raise ProviderError("InvalidConfiguration", f"comparison log: {exc}") from exc
    with handle:
        try:
            yield handle
        finally:
            try:
                os.fsync(handle.fileno())
            except OSError as exc:
                raise ProviderError("TransportFailure", f"sync comparison log: {exc}") from exc


def _append(handle, record):
    # Keep the type and identity at fixed offsets so reopened logs can be checked
    # without parsing an unbounded first record. ComparisonID uses sorted keys.
    fields = {key: record[key] for key in ("Format", "ComparisonID", "ComponentID")}
    fields.update(record)
    data = memoryview(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
    try:
        with _locked(handle):
            while data:
                written = handle.write(data)
                if not written:
                    raise OSError("comparison log write made no progress")
                data = data[written:]
    except OSError as exc:
        raise ProviderError("TransportFailure", f"write comparison log: {exc}") from exc


def _expected_wire(value, error):
    # Encode the reference result without using the worker's response parser.
    if error == "IntegerRange":
        return b"A8RS\x01\x01\x01\0\0\0\0\0".hex()
    if error is None and type(value) is int and 0 <= value <= 0xffffffff:
        return (b"A8RS\x01\x01\0\0" + value.to_bytes(4, "little")).hex()
    return None


def _native_error(observation):
    status, reason = observation["status"], observation["reason"]
    if status == "Ok":
        return None
    if status in ("IntegerRange", "ProtocolError"):
        return status
    if status == "Unknown" and reason in ("WorkerFailure", "TransportFailure", "Timeout",
                                          "ResourceLimitExceeded", "IdentityMismatch"):
        return reason
    return "ProtocolError"


def _unavailable(error):
    return {"status": "Unknown", "reason": error.code, "detail": error.detail, "value": None,
            "responseHex": None, "exitCode": None, "signal": None, "stderrHex": None,
            "requestHash": None}


class _Route:
    def __init__(self, mode, reference, journal):
        self.mode = mode
        self.reference = reference
        self.journal = journal
        self.worker = None
        self.failure = None
        self.lock = threading.RLock()
        self.active = True
        self.counts = dict.fromkeys(("tokens", "pythonCalls", "nativeAttempts", "nativeProcesses",
                                    "matches", "mismatches", "pythonNs", "nativeNs"), 0)

    def summary(self):
        return {
            "format": "AURA.CJ1.Provider/1", "configVersion": 1, "mode": self.mode,
            "primary": "native" if self.mode == "native" else "bootstrap",
            "ComponentID": COMPONENT,
            "identityVerified": self.worker is not None,
            "ValidationID": VALIDATION if self.worker is not None else None,
            "ELFHash": SUBJECT["ELFHash"] if self.worker is not None else None,
            "preflightError": self.failure.code if self.failure else None,
            "preflightDetail": self.failure.detail if self.failure else None,
        } | self.counts

    def _python(self, token):
        self.counts["pythonCalls"] += 1
        start = time.monotonic_ns()
        try:
            return self.reference(token)
        finally:
            self.counts["pythonNs"] += time.monotonic_ns() - start

    def _native(self, token):
        if self.failure:
            return _unavailable(self.failure)
        host, fd = self.worker
        frame = host.encode_request(token)
        self.counts["nativeAttempts"] += 1
        try:
            obs = host._exchange([f"/proc/self/fd/{fd}"], frame, pass_fds=(fd,))
        except (TimeoutError, OSError) as exc:
            # The W8.2 host normally returns this as an observation.
            code = "Timeout" if isinstance(exc, TimeoutError) else "TransportFailure"
            return _unavailable(ProviderError(code, str(exc))) | {"requestHash": digest(frame)}
        if obs["exitCode"] is not None or obs["signal"] is not None:
            self.counts["nativeProcesses"] += 1
        return obs

    def integer(self, token):
        with self.lock:
            if not self.active:
                raise ProviderError("InvalidConfiguration", "provider selection is closed")
            return self._integer(token)

    def _integer(self, token):
        self.counts["tokens"] += 1
        if self.mode == "bootstrap":
            return self._python(token)
        if self.mode == "compare":
            return self._compare(token)
        start = time.monotonic_ns()
        try:
            obs = self._native(token)
        finally:
            self.counts["nativeNs"] += time.monotonic_ns() - start
        error = _native_error(obs)
        if error == "IntegerRange":
            raise ValueError(error)
        if error:
            raise ProviderError(error, obs.get("detail") or obs["reason"] or obs["status"])
        return obs["value"]

    def _compare(self, token):
        python_before = self.counts["pythonNs"]
        value = python_error = exception = None
        try:
            value = self._python(token)
        except Exception as exc:
            exception = exc
            python_error = ("IntegerRange" if type(exc) is ValueError and exc.args == ("IntegerRange",)
                            else f"{type(exc).__name__}: {exc}")
        python_duration = self.counts["pythonNs"] - python_before
        start = time.monotonic_ns()
        obs = self._native(token)
        native_duration = time.monotonic_ns() - start
        self.counts["nativeNs"] += native_duration
        native_error = _native_error(obs)
        expected = _expected_wire(value, python_error)
        matched = (expected is not None and obs["responseHex"] == expected
                   and python_error == native_error and type(value) is type(obs["value"])
                   and value == obs["value"] and obs["exitCode"] == 0
                   and obs["signal"] is None and obs["stderrHex"] == "")
        self.counts["matches" if matched else "mismatches"] += 1
        raw = token.encode("utf-8", "surrogatepass")
        record = {
            "Format": LOG_FORMAT, "ConfigVersion": 1,
            "Ordinal": self.counts["tokens"], "ComponentID": COMPONENT,
            "ComponentVersion": SUBJECT["ComponentVersion"], "RevisionID": SUBJECT["SourceRevision"],
            "BuildID": SUBJECT["BuildID"], "ValidationID": VALIDATION, "ELFHash": SUBJECT["ELFHash"],
            "IdentityVerified": self.worker is not None,
            "InputHash": digest(CONTRACT.encode("ascii") + b"\0" + raw),
            "InputBytesHash": digest(raw), "RequestHash": obs["requestHash"],
            "PythonResult": value, "AURAResult": obs["value"], "PythonError": python_error,
            "AURAError": native_error, "AURADiagnostic": obs.get("detail") or obs["reason"],
            "ExpectedWireResponse": expected, "WireResponse": obs["responseHex"],
            "ExitCode": obs["exitCode"], "Signal": obs["signal"], "StderrHex": obs["stderrHex"],
            "MatchStatus": "Match" if matched else "Mismatch",
        }
        if not matched:
            record["Counterexample"] = {"token": token}
        record["ComparisonID"] = digest(_json(record))
        record.update(PythonDuration=python_duration, AURADuration=native_duration)
        _append(self.journal, record)
        if exception is not None:
            raise exception
        return value


@contextmanager
def selection(mode="bootstrap", *, reference, log_path=None, version=1):
    """Select once per operation. The reference is the decoder's original integer()."""
    if type(version) is not int or version != 1 or mode not in ("bootstrap", "native", "compare"):
        raise ProviderError("InvalidConfiguration", f"provider version={version!r}, mode={mode!r}")
    if not callable(reference):
        raise ProviderError("InvalidConfiguration", "reference must be callable")
    with ExitStack() as stack:
        journal = stack.enter_context(_journal(log_path)) if mode == "compare" else None
        route = _Route(mode, reference, journal)
        if mode != "bootstrap":
            try:
                route.worker = open_worker(ROOT, stack)
            except ProviderError as exc:
                if mode == "native":
                    raise
                route.failure = exc
        try:
            yield route
        finally:
            # An escaped bound callback must never launch using a recycled fd.
            with route.lock:
                route.active = False
