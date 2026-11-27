"""Publish an existing simulated provider receipt to its read-side view.

This test controller operates on the external ledger, independently of AURA.
It can expose an existing decision and alter its presentation for negative tests.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import zlib


MODES = ("visible", "wrong-amount", "wrong-operation", "wrong-source", "wrong-order",
         "wrong-method", "wrong-attempt")
CAPACITY = 4 * 1024 * 1024
PREFIX = "AURA23/visibility/"


def private_writer(path):
    if os.name != "nt":
        import fcntl
        file = path.open("r+b", buffering=0)
        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            file.close()
            raise
        return file
    import ctypes
    from ctypes import wintypes
    import msvcrt
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    handle = create(str(path.resolve()), 0xC0000000, 0, None, 3, 0x80, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(wintypes.HANDLE(handle))
        raise
    return os.fdopen(fd, "r+b", buffering=0)


def read_frames(image):
    if len(image) > CAPACITY:
        raise ValueError("ledger over capacity")
    records = {}
    keys = set()
    pos = 0
    while pos < len(image):
        remaining = len(image) - pos
        if image[pos:pos + 4] != b"ARD1"[:min(4, remaining)]:
            raise ValueError("invalid ledger framing")
        if remaining < 12:
            break
        length, complement = struct.unpack_from(">II", image, pos + 4)
        if not 0 < length <= 16384 or length ^ complement != 0xffffffff:
            raise ValueError("invalid ledger length")
        end = pos + 12 + length
        if len(image) < end + 4:
            break
        body = image[pos + 12:end]
        checksum, = struct.unpack_from(">I", image, end)
        trailer = image[end + 4:end + 8]
        if zlib.crc32(body) != checksum or not b"CMT1".startswith(trailer):
            raise ValueError("damaged ledger record")
        if len(trailer) != 4:
            break
        item = json.loads(body)
        if set(item) != {"id", "key", "code", "value"} or item["id"] in records:
            raise ValueError("invalid receipt identity")
        if item["code"] != ("duplicate" if item["key"] in keys else "ok"):
            raise ValueError("invalid provider decision")
        records[item["id"]] = item
        keys.add(item["key"])
        pos = end + 8
    return pos, records, keys


def publish(ledger, operation, mode="visible"):
    if not re.fullmatch("[a-f0-9]{64}", operation) or mode not in MODES:
        raise ValueError("invalid payment ID or visibility mode")
    with private_writer(Path(ledger)) as file:
        pos, records, keys = read_frames(file.read(CAPACITY + 1))
        original = records.get(operation)
        if not original or original["key"].startswith(PREFIX) or original["code"] != "ok":
            raise ValueError("original provider decision unavailable")
        index = 1
        last_mode = None
        while index <= 32:
            key = f"{PREFIX}{operation}/{index}"
            if key not in keys:
                break
            last_mode = next(row["value"] for row in records.values() if row["key"] == key and row["code"] == "ok")
            index += 1
        if last_mode == mode:
            return {"payment": operation, "presentation": mode, "serial": index - 1, "status": "duplicate"}
        if index > 32 or len(records) >= 8192:
            raise ValueError("fixture presentation budget exhausted")
        key = f"{PREFIX}{operation}/{index}"
        identity = hashlib.sha256(("AURA23-EXTERNAL-VIEW/" + key).encode()).hexdigest()
        if identity in records:
            raise ValueError("presentation ID collision")
        body = json.dumps({"id": identity, "key": key, "value": mode, "code": "ok"},
                          sort_keys=True, separators=(",", ":")).encode()
        frame = b"ARD1" + struct.pack(">II", len(body), len(body) ^ 0xffffffff)
        frame += body + struct.pack(">I", zlib.crc32(body))
        if pos + len(frame) + 4 > CAPACITY:
            raise ValueError("ledger over capacity")
        file.seek(pos)
        file.truncate()
        if file.write(frame) != len(frame):
            raise OSError("short presentation write")
        os.fsync(file.fileno())
        if file.write(b"CMT1") != 4:
            raise OSError("short presentation commit")
        os.fsync(file.fileno())
        return {"payment": operation, "presentation": mode, "serial": index, "status": "published"}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ledger", type=Path)
    cli.add_argument("payment")
    cli.add_argument("--mode", choices=MODES, default="visible")
    args = cli.parse_args()
    print(json.dumps(publish(args.ledger, args.payment, args.mode), sort_keys=True))
