"""Replay must enforce the same status/code correlation as a live adapter session."""
import json
import shutil
import struct
import subprocess
import zlib

from stand import ENV, Project, require


def replace_status(image_path, row):
    """Change just the observation status in a closed test image with a valid CRC."""
    original = image_path.read_bytes()
    require(original[:8] == b"AURAIMG\x14", "unexpected test image format")
    body = original[16:]
    key = f"run/day/j/{row['sequence']}".encode()
    prefix = struct.pack(">I", len(key)) + key
    require(body.count(prefix) == 1, "expected one observation record")
    start = body.index(prefix) + len(prefix)
    length, = struct.unpack_from(">I", body, start)
    end = start + 4 + length
    record = body[start + 4:end]
    require(json.loads(record) == row, "selected a different journal record")
    old_status = b'"status":"absent"'
    require(record.count(old_status) == 1, "unexpected test observation")
    changed = record.replace(old_status, b'"status":"unknown"')
    body = body[:start] + struct.pack(">I", len(changed)) + changed + body[end:]
    image_path.write_bytes(original[:8] + struct.pack(">II", len(body), zlib.crc32(body)) + body)


def check_replay_status(active):
    # All writes below target a private copy; query opens the shared resource read-only.
    p = Project(active.exe, active.work / "replay-status")
    shutil.copytree(active.path, p.path)
    operation = p.create("save", "no-receipt")
    dispatch = subprocess.run([p.exe, p.path, "dispatch", "day", operation],
                              env={**ENV, "AURA_EFFECT_CRASH": "sent"}, timeout=35, capture_output=True)
    require(dispatch.returncode == 83, "test must stop after logging send, before adapter I/O")
    recovered = p.data("reconcile", "day", operation)
    require(recovered["status"] == "unknown" and recovered["outcome"]["code"] == "absent",
            "expected an authoritative negative receipt")
    rows = [r for r in p.data("journal", "day") if r.get("operation") == operation and r.get("source") == "query"]
    require(len(rows) == 1 and rows[0]["status"] == rows[0]["outcome"]["code"] == "absent",
            "unexpected query history")
    require("match run=day" in p.run("replay", "day"), "original history did not replay")
    replace_status(p.path / "project.aura", rows[0])
    require("external status and result code disagree" in p.run("replay", "day", code=1),
            "replay failed to diagnose the mismatched status/code")
    print("PASS replay matches a genuine absent receipt and rejects a journal with only its status changed")
