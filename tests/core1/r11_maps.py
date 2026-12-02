"""Verify the normalized memory map and pre-publication errors through the R11 ELF."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT, load, sha


PAGE = 4096
HIGH = 1 << 38
MAX = (1 << 64) - 1
REPLY = struct.Struct("<12Q")


def frame(header, entries, queries):
    words = [*header, len(entries), len(queries)]
    for row in [*entries, *queries]:
        words.extend(row)
    return struct.pack(f"<{len(words)}Q", *words)


def execute(image, data, exit_code=0):
    proc = subprocess.run([image], input=data, capture_output=True, timeout=30)
    assert (proc.returncode, proc.stderr) == (exit_code, b""), (proc.returncode, proc.stderr)
    assert len(proc.stdout) % REPLY.size == 0, proc.stdout
    return list(REPLY.iter_unpack(proc.stdout))


def verify(image):
    entries = [(HIGH+8*PAGE, 2, 1), (HIGH+5*PAGE, 2, 0), (HIGH+PAGE, 1, 0), (HIGH+2*PAGE, 3, 0)]
    query = [(9, i, 0, 0, 0) for i in range(4)]
    rows = execute(image, frame([PAGE,HIGH,10,128], entries, query))
    assert [r[0] for r in rows] == [0,0,0,0,4], rows
    assert [r[1:4] for r in rows[1:4]] == [(HIGH,1,1),(HIGH+PAGE,6,0),(HIGH+7*PAGE,3,1)], rows
    assert all(r[4:11] == (10,6,0,4,0,6,6*PAGE) for r in rows), rows
    empty = execute(image, frame([PAGE,HIGH,10,128], [], query[:1]))
    assert empty[1][1:8] == (HIGH,10,1,10,0,0,10), empty
    rejected = {}
    for label, header, ranges, expected in [
        ("overlap-after-sort", [PAGE,0,4,32], [(PAGE,3,0),(PAGE,1,1)], 9),
        ("unknown-map-kind", [PAGE,0,4,32], [(0,1,9)], 20),
        ("empty-entry", [PAGE,0,4,32], [(PAGE,0,0)], 2),
        ("end-address-overflow", [PAGE,0,4,32], [(MAX-PAGE+1,1,0)], 3),
        ("byte-count-overflow", [PAGE,0,4,32], [(PAGE,1 << 60,0)], 3),
        ("unaligned-address", [PAGE,0,4,32], [(1,1,0)], 4),
        ("below-window", [PAGE,PAGE,3,32], [(0,1,0)], 4),
        ("above-window", [PAGE,0,3,32], [(0,4,0)], 4),
        ("window-overflow", [PAGE,MAX-PAGE+1,1,32], [], 3),
        ("zero-page-size", [0,0,4,32], [], 2),
        ("invalid-page-size", [3,0,4,32], [], 4),
        ("initial-metadata-refusal", [PAGE,0,4,0], [(0,4,0)], 13),
        ("partial-initialization", [PAGE,0,8,1], [(0,4,0),(4*PAGE,4,1)], 14),
    ]:
        answer = execute(image, frame(header, ranges, [(7,0,0,0,0)]))
        assert answer == [(expected,)+(0,)*11], (label,answer)
        rejected[label] = answer[0][0]
    packet = frame([PAGE,0,4,32],[(0,4,0)],[(1,1,7,0,0)])
    assert execute(image,packet+b"trailing") == [(22,)+(0,)*11]
    assert execute(image,packet[:-1],64) == []
    assert execute(image,packet[:-8],64) == []
    return {"highAddress":HIGH, "normalizedRanges":[list(r[1:4]) for r in rows[1:4]],
            "statistics":list(rows[0][4:]), "emptyMapRange":list(empty[1][1:4]), "rejected":rejected,
            "frame":{"extraWord":22, "partialWordExit":64, "missingWordExit":64, "truncatedOutputBytes":0}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, default=ROOT/"build/core1/r11/frame-allocator")
    parser.add_argument("--report", type=Path, default=ROOT/"evidence/core1/r11-maps.json")
    args = parser.parse_args()
    image = args.elf.absolute()
    manifest = load(Path(str(image)+".manifest.json"))
    assert manifest["artifactHash"] == sha(image)
    result = verify(image)
    result.update(status="Accepted", elf=manifest["artifactHash"], buildID=manifest["buildID"],
                  testSource=sha(Path(__file__)))
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print("Accepted: normalized snapshot at 2^38, 13 rejected maps and initialization failures, exact framing")


if __name__ == "__main__":
    main()
