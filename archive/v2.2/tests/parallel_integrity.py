"""An offline scheduler replay must reject semantic damage even with a valid image CRC."""
import json
import struct
import tempfile
import zlib
from pathlib import Path
from stand import native, require


def records(image):
    require(image[:8] == b"AURAIMG\x16", "expected V2.2 image")
    size, checksum = struct.unpack_from(">II", image, 8)
    body = image[16:]
    require(len(body) == size and zlib.crc32(body) == checksum, "invalid reference image")
    total, = struct.unpack_from(">I", body)
    pos = 4
    result = {}
    for _ in range(total):
        key_size, = struct.unpack_from(">I", body, pos)
        pos += 4
        key = body[pos:pos + key_size].decode("utf-8")
        pos += key_size
        value_size, = struct.unpack_from(">I", body, pos)
        begin = pos + 4
        result[key] = (begin, begin + value_size)
        pos = begin + value_size
    require(pos == len(body), "unexpected trailing image data")
    return body, result


def edit_field(image, parsed, key, field, replacement):
    body, offsets = parsed
    begin, end = offsets[key]
    original = body[begin:end]
    item = json.loads(original)
    label = json.dumps(field).encode() + b":"
    old = label + json.dumps(item[field], sort_keys=True, separators=(",", ":")).encode()
    new = label + json.dumps(replacement, sort_keys=True, separators=(",", ":")).encode()
    require(old != new and original.count(old) == 1, "nonunique field in test record")
    changed = original.replace(old, new)
    require(json.loads(changed) == {**item, field: replacement}, "changed another field")
    body = body[:begin - 4] + struct.pack(">I", len(changed)) + changed + body[end:]
    return image[:8] + struct.pack(">II", len(body), zlib.crc32(body)) + body


def check_parallel_integrity(p, public):
    image = (Path(public) / "project.aura").read_bytes()
    parsed = records(image)
    prefixes = [k[:-len("revision")] for k in parsed[1] if k.startswith("parallel/") and k.endswith("/revision")]
    require(len(prefixes) == 1, "expected one parallel run in demo image")
    prefix = prefixes[0]
    run = prefix.split("/")[1]
    view = json.loads(native(p.exe, public, "p-show", run))
    require(view["complete"] and "match run=" in native(p.exe, public, "p-replay", run), "baseline replay")
    writes = [(i, t) for i, t in enumerate(view["tasks"]) if t.get("authority", {}).get("scope", {}).get("allowWrite")]
    require(len(writes) >= 2, "expected two competing writes")
    first, second = writes[0], writes[1]
    require(first[1]["resourceClass"] == second[1]["resourceClass"] and first[1]["wave"] < second[1]["wave"],
            "writes should originally be serialized")
    key = prefix + f"task/{second[0]}"
    last = len(view["published"]) - 1
    wave_limit = max(t.get("wave", 0) for t in view["tasks"])
    trials = [
        (key, "wave", wave_limit + 1, ("invalid admission wave",)),
        (key, "wave", first[1]["wave"], ("conflicting concurrent tasks", "quota mismatch", "concurrent task count")),
        (key, "resourceClass", "R999", ("parallel reservation snapshot mismatch",)),
        (prefix + f"pub/{last}", "stateHash", "0" * 64, ("publication replay mismatch",)),
    ]
    with tempfile.TemporaryDirectory(dir=p.work) as folder:
        for i, (key, field, new, expected) in enumerate(trials):
            project = Path(folder) / str(i)
            project.mkdir()
            (project / "project.aura").write_bytes(edit_field(image, parsed, key, field, new))
            diagnosis = native(p.exe, project, "p-replay", run, code=1)
            require(any(message in diagnosis for message in expected), f"{field} diagnosis: {diagnosis}")
    print("PASS offline replay rejects an impossible wave, a conflicting wave, a changed resource class and a changed publication")

