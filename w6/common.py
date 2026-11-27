"""Bounded evidence inputs and canonical identities shared by W6 checks."""
import hashlib
import json
import os
from pathlib import Path
import stat

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "w6"
LIMIT = 64 * 1024 * 1024


class Issue(Exception):
    def __init__(self, code, detail, status="Rejected"):
        self.code, self.detail, self.status = code, detail, status
        super().__init__(code, detail)


def need(condition, code, detail):
    if not condition:
        raise Issue(code, detail)


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "DuplicateKey", key)
            result[key] = value
        return result
    def constant(value):
        raise Issue("NonCanonicalNumber", value)
    try:
        result = json.loads(raw, object_pairs_hook=unique, parse_constant=constant)
        todo = [(result, 0)]
        count = 0
        while todo:
            item, depth = todo.pop()
            count += 1
            if count > 2_000_000 or depth > 160:
                raise Issue("ResourceLimit", "JSON nodes/depth", "Unknown")
            if isinstance(item, (dict, list)):
                children = item.values() if isinstance(item, dict) else item
                todo.extend((v, depth + 1) for v in children)
        return result
    except (UnicodeError, ValueError) as exc:
        raise Issue("InvalidJSON", str(exc)) from exc
    except (MemoryError, RecursionError) as exc:
        raise Issue("ResourceLimit", "JSON", "Unknown") from exc


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


class Snapshot:
    def __init__(self, budget=192 * 1024 * 1024):
        self.files = {}
        self.remaining = budget

    def read(self, path, limit=LIMIT):
        path = Path(path)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as stream:
                st = os.fstat(fd)
                need(stat.S_ISREG(st.st_mode), "InvalidFile", path.name)
                limit = min(limit, self.remaining)
                if st.st_size > limit:
                    raise Issue("ResourceLimit", path.name, "Unknown")
                raw = stream.read(limit + 1)
                if len(raw) > limit:
                    raise Issue("ResourceLimit", path.name, "Unknown")
                need(stamp(st) == stamp(os.fstat(fd)), "SnapshotChanged", str(path))
            previous = self.files.setdefault(path, stamp(st))
            need(previous == stamp(st), "SnapshotChanged", str(path))
            self.remaining -= len(raw)
            return raw
        except OSError as exc:
            raise Issue("EvidenceUnavailable", str(exc), "Unknown") from exc

    def confirm(self):
        for path, initial in self.files.items():
            try:
                need(initial == stamp(path.lstat()), "SnapshotChanged", str(path))
            except FileNotFoundError as exc:
                raise Issue("SnapshotChanged", str(path)) from exc

