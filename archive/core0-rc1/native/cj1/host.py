"""Isolated Linux client for AURA.CJ1.UIntToken/1. Invoke from the project or by path."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
COMPONENT = "cj1-uint-token"
CONTRACT = "AURA.CJ1.UIntToken/1"
RECEIPT = "evidence/bootstrap/w8.2-component.json"
WORKER = "evidence/bootstrap/w8.2/worker"
STDERR_LIMIT = 4096


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def encode_request(token):
    if len(token) > 10 or not token.isascii():
        return b"A8RQ\x01\x01\x0b\0" + bytes(10)
    return b"A8RQ\x01\x01" + bytes((len(token), 0)) + token.encode("ascii").ljust(10, b"\0")


def _request_error(frame):
    if len(frame) < 18:
        return "TruncatedInput"
    if len(frame) != 18 or frame[:4] != b"A8RQ":
        return "InvalidFrame"
    if frame[4] != 1:
        return "UnsupportedProtocol"
    n = frame[6]
    used = 0 if n == 11 else n
    if frame[5] != 1 or n > 11 or frame[7] or any(frame[8 + used:]):
        return "InvalidFrame"
    return None


def _classify(frame, out, err, code):
    if code < 0:
        limit = -code in (signal.SIGXCPU, signal.SIGXFSZ)
        return "Unknown", "ResourceLimitExceeded" if limit else "WorkerFailure", None
    if code == 64 and not out:
        return "ProtocolError", _request_error(frame) or "InvalidFrame", None
    if code == 70 and not out:
        return "Unknown", "WorkerFailure", None
    if code not in (0, 64, 70):
        return "Unknown", "WorkerFailure", None
    if code or err:
        return "ProtocolError", "InvalidFrame", None
    if len(out) < 12:
        return "ProtocolError", "TruncatedOutput", None
    if len(out) != 12 or out[:4] != b"A8RS":
        return "ProtocolError", "InvalidFrame", None
    if out[4] != 1:
        return "ProtocolError", "UnsupportedProtocol", None
    if _request_error(frame) or out[5] != 1 or out[6] > 1 or out[7] or (out[6] and any(out[8:])):
        return "ProtocolError", "InvalidFrame", None
    if out[6]:
        return "IntegerRange", None, None
    return "Ok", None, int.from_bytes(out[8:12], "little")


def _observation(frame, out, err, code, started, outcome):
    status, reason, value = outcome
    return {
        "ComponentID": COMPONENT, "protocol": CONTRACT, "status": status, "reason": reason,
        "value": value, "exitCode": code if code is not None and code >= 0 else None,
        "signal": -code if code is not None and code < 0 else None,
        "requestHash": digest(frame), "responseHash": digest(out), "responseHex": out.hex(),
        "stderrHex": err.hex(), "elapsedNs": time.monotonic_ns() - started,
    }


def _kill_group(proc):
    # The leader may already have exited while a descendant still holds a pipe.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def _exchange(argv, frame, *, timeout=5.0, pass_fds=()):
    started = time.monotonic_ns()
    deadline = started / 1e9 + timeout
    out, err = bytearray(), bytearray()
    proc = None
    outcome = None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True, pass_fds=pass_fds,
                                bufsize=0)
        offset = 0
        with selectors.DefaultSelector() as mux:
            for stream in (proc.stdout, proc.stderr):
                os.set_blocking(stream.fileno(), False)
                mux.register(stream, selectors.EVENT_READ)
            if frame:
                os.set_blocking(proc.stdin.fileno(), False)
                mux.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
            while mux.get_map() and outcome is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                for key, _ in mux.select(remaining):
                    stream = key.fileobj
                    if stream is proc.stdin:
                        try:
                            offset += os.write(key.fd, memoryview(frame)[offset:])
                        except BlockingIOError:
                            continue
                        if offset < len(frame):
                            continue
                    else:
                        stdout = stream is proc.stdout
                        buf, limit = (out, 12) if stdout else (err, STDERR_LIMIT)
                        try:
                            data = os.read(key.fd, limit + 1 - len(buf))
                        except BlockingIOError:
                            continue
                        if data:
                            buf.extend(data)
                            if len(buf) > limit:
                                if stdout:
                                    outcome = ("ProtocolError", "InvalidFrame", None)
                                else:
                                    del err[STDERR_LIMIT:]
                                    outcome = ("Unknown", "ResourceLimitExceeded", None)
                                break
                            continue
                    mux.unregister(stream)
                    stream.close()
        if outcome is None:
            code = proc.wait(timeout=max(0, deadline - time.monotonic()))
            outcome = _classify(frame, out, err, code)
    except (TimeoutError, subprocess.TimeoutExpired):
        outcome = ("Unknown", "Timeout", None)
    except OSError:
        outcome = ("Unknown", "TransportFailure", None)
    finally:
        if proc is not None:
            if outcome is None or proc.returncode is None:
                _kill_group(proc)
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                stream.close()
    return _observation(frame, out, err, proc.returncode if proc else None, started, outcome)


def invoke_frame(frame):
    """Execute only the image selected and pinned by the workspace migration manifest."""
    started = time.monotonic_ns()
    identity = {"ComponentVersion": None, "ObjectHash": None, "ELFHash": None, "ValidationID": None}
    try:
        registry = json.loads((ROOT / "manifests/migration.json").read_bytes())
        row = next(item for item in registry["components"] if item["ComponentID"] == COMPONENT)
        selected = row["nativeBuild"]
        raw = (ROOT / RECEIPT).read_bytes()
        if selected["path"] != RECEIPT or digest(raw) != selected["sha256"]:
            raise ValueError("receipt")
        receipt = json.loads(raw)
        if (receipt["ComponentID"] != COMPONENT or receipt["Contract"] != CONTRACT
                or receipt["ProtocolVersion"] != 1 or row["contractVersion"] != CONTRACT
                or receipt["WorkerPath"] != WORKER or receipt["ELFHash"] != row["nativeArtifactHash"]):
            raise ValueError("identity")
        identity.update({name: receipt[name] for name in identity})
        image = (ROOT / WORKER).read_bytes()
        if digest(image) != receipt["ELFHash"]:
            raise ValueError("image")
    except (ValueError, KeyError, TypeError, StopIteration):
        return _observation(frame, b"", b"", None, started, ("Unknown", "IdentityMismatch", None)) | identity
    except OSError:
        return _observation(frame, b"", b"", None, started, ("Unknown", "TransportFailure", None)) | identity

    # Execute the bytes just verified. Concurrent replacement of a file in the checkout
    # between checking its digest and exec cannot substitute another program.
    try:
        flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os, "MFD_EXEC", 0)
        with os.fdopen(os.memfd_create(COMPONENT, flags), "wb", buffering=0) as handle:
            remaining = memoryview(image)
            while remaining:
                remaining = remaining[handle.write(remaining):]
            fd = handle.fileno()
            os.fchmod(fd, 0o500)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                        | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            return _exchange([f"/proc/self/fd/{fd}"], frame, pass_fds=(fd,)) | identity
    except OSError:
        return _observation(frame, b"", b"", None, started, ("Unknown", "TransportFailure", None)) | identity


def invoke(token):
    return invoke_frame(encode_request(token))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("token")
    result = invoke(parser.parse_args().token)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    raise SystemExit(0 if result["status"] in ("Ok", "IntegerRange") else 1)
