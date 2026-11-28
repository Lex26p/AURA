"""Sealed W8.8 component transport. AURA issues commands and owns every stage verdict."""
from contextlib import ExitStack
import ctypes
from _ctypes import dlclose
import fcntl
import os
from pathlib import Path
import struct

from native.driver import abi
from w5.support import Fault, bounded, check, parse, sha

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RELEASE = ROOT / "evidence/bootstrap/w8.8"


def stage_id(stage):
    try:
        return abi.STAGES.index(stage) + 1
    except ValueError as exc:
        raise Fault("InvalidEvidence", {"stage": stage}, stage="driver") from exc


class Controller:
    """One compilation. next() issues an idempotent request, finish() returns its verdict."""

    def __init__(self, target="linux-x64", profile="core0"):
        registry = parse(bounded(ROOT / "manifests/native-driver.json"))
        raw = bounded(RELEASE / "component.json")
        check(sha(raw) == registry["componentManifestSHA256"], "InvalidEvidence", "driver registration")
        meta = parse(raw)
        image = bounded(RELEASE / "driver.so")
        source = bounded(HERE / "driver.cj1")
        check(meta["format"] == "AURA.NativeDriver/1" and not meta["partial"]
              and sha(source) == meta["source"] and sha(image) == meta["image"]
              and sha(bounded(HERE / "abi.py")) == registry["controlABIHash"],
              "InvalidEvidence", "native driver component")
        self.revision = parse(source)["revisionID"]
        check(self.revision == registry["acceptedRevision"], "InvalidEvidence", "driver revision")
        self.identity = meta["image"]
        self._resources = ExitStack()
        try:
            fd = os.memfd_create("AURA-driver", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os, "MFD_EXEC", 0))
            self._resources.callback(os.close, fd)
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(image)
            os.fchmod(fd, 0o500)
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
            check((fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals) == seals, "InvalidEvidence", "driver image seal")
            self._lib = ctypes.CDLL(f"/proc/self/fd/{fd}")
            self._resources.callback(dlclose, self._lib._handle)
            self._exports = {}
            for name, arity in abi.SYMBOLS.items():
                export = getattr(self._lib, meta["symbols"][name])
                export.argtypes = [ctypes.POINTER(ctypes.c_uint32)] + [ctypes.c_uint32] * arity
                export.restype = ctypes.c_uint32
                self._exports[name] = export
            self._mem = (ctypes.c_uint32 * abi.WORDS)()
            target_bytes = target.encode("utf-8")
            profile_bytes = profile.encode("utf-8")
            for start, token, size in ((abi.TARGET, target_bytes, 9), (abi.PROFILE, profile_bytes, 5)):
                prefix = token[:size]
                self._mem[start:start + len(prefix)] = prefix
            self._call("dInit", min(len(target_bytes), 10), min(len(profile_bytes), 6))
        except BaseException:
            self._resources.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._exports.clear()
        self._resources.close()

    def _call(self, name, *args):
        return self._exports[name](self._mem, *args)

    @property
    def verdict(self):
        return abi.STATES[self._mem[abi.VERDICT]]

    @property
    def last_accepted(self):
        last = self._mem[abi.LAST]
        return abi.STAGES[last - 1] if last else None

    @property
    def reused(self):
        return [name for i, name in enumerate(abi.STAGES, 1) if self._mem[abi.REUSED + i]]

    def statuses(self):
        return {name: abi.STATES[self._mem[abi.STATUS + i]] for i, name in enumerate(abi.STAGES, 1)}

    def next(self):
        command = self._call("dNext")
        return abi.STAGES[command - 1] if command else None

    def finish(self, stage, verdict="Accepted", *, reused=False):
        state = abi.STATES.index(verdict) if verdict in abi.STATES else 0
        if self._call("dFinish", stage_id(stage), state, bool(reused)) != 1:
            raise Fault("InvalidEvidence", {"stage": stage, "completion": verdict,
                        "status": self.statuses()}, stage="driver")

    def can_reuse(self, stage, expected_key, cached_key):
        """Authorize a matching accepted cache record. The caller verifies its bytes and provenance."""
        self._call("dReuse", 0)
        for slot, digest in ((abi.EXPECTED_KEY, expected_key), (abi.CACHED_KEY, cached_key)):
            if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
                return False
            try:
                raw = bytes.fromhex(digest[7:])
            except ValueError:
                return False
            if len(raw) != 32:
                return False
            self._mem[slot:slot + 8] = struct.unpack(">8I", raw)
        return bool(self._call("dReuse", stage_id(stage)))

    def hosted_entry(self, found, parameter_count, result_is_u8, external_region):
        code = self._call("dHosted", bool(found), parameter_count, bool(result_is_u8), bool(external_region))
        return (None, "HostedEntrySignature", "HostedEntryRegion")[code]
