"""Reproduce the native transport and its limits using one admitted SH2 ELF (Linux)."""
import argparse
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"native/core1-compiler"))
import sh2_wire as wire
from frontend import Diagnostic
from publication import digest


DOCUMENT = "map.cj1"
PROFILE = {"profile": "Core1", "profileVersion": 1}
OBSERVATION = {"module": "memoryMap", "status": "Accepted"}
OPTIONS = {"document": DOCUMENT, "profile": PROFILE, "observation": OBSERVATION}


def refuse(action, code, detail=None):
    try:
        action()
    except Diagnostic as exc:
        assert exc.code == code and exc.stage == "sh2-wire", (code, exc.code, exc.detail)
        assert detail is None or detail == exc.detail, (detail, exc.detail)
        return {"expected": code, "actual": exc.code, "stage": exc.stage, "detail": exc.detail}
    raise AssertionError("expected refusal " + code)


def direct(fd, frame, expected_code):
    run = subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=(fd,), input=frame, capture_output=True,
                         timeout=5, cwd="/", env={})
    assert run.returncode == expected_code and not run.stderr, (run.returncode, run.stderr)
    return {"inputHash": digest(frame), "inputBytes": len(frame), "expectedExit": expected_code,
            "exit": run.returncode, "partialBytes": len(run.stdout), "phase": "native wire"}


def image_cases(fd, original):
    assert original.endswith(b"\n")
    # This file may be replaced independently. The executable receives no path.
    with TemporaryDirectory(prefix="sh2-wire-test-") as directory:
        source = Path(directory)/DOCUMENT
        source.write_bytes(original)
        captured = source.read_bytes()
        source.write_bytes(original[:-1] + b" ")
        next_snapshot = source.read_bytes()
        cases = {"original": captured, "trailingSpace": next_snapshot, "over16KiB": captured + b" " * 16385}
        records = {}
        for label, raw in cases.items():
            assert json.loads(raw) == json.loads(original)
            receipt = wire.exchange(fd, raw, **OPTIONS)
            assert receipt == wire.expected_receipt(raw, **OPTIONS)
            assert receipt["rawBytes"] == len(raw) and receipt["rawHash"] == digest(raw)
            records[label] = receipt
        assert records["original"]["rawHash"] != records["trailingSpace"]["rawHash"]
        return records


def budget_cases(fd):
    limit = wire.MAX_RAW
    largest = wire.exchange(fd, b" " * limit, **OPTIONS)
    assert largest["rawBytes"] == limit
    # Independently recorded vector with both byte fields at their limits in the same exchange.
    empty_meta = b'{"document":"map.cj1","observation":{"filler":"","status":"Accepted"},"profile":{}}'
    full_raw = bytes(range(256)) * (1048576 // 256)
    full_observation = {"status": "Accepted", "filler": "x" * (1048576 - len(empty_meta))}
    full = wire.exchange(fd, full_raw, document="map.cj1", profile={}, observation=full_observation)
    maximum = {k: full[k] for k in ("rawBytes", "rawHash", "metadataBytes", "metadataHash")}
    maximum["replyBytes"] = wire.reply_size(full["rawBytes"], full["metadataBytes"])
    assert maximum == {"rawBytes": 1048576, "metadataBytes": 1048576, "replyBytes": 2097192,
                       "rawHash": "sha256:fbbab289f7f94b25736c58be46a994c441fd02552cc6022352e3d86d2fab7c83",
                       "metadataHash": "sha256:73a6645c2a60ab7a0a887bf44361330accdc2059cb3891bfe1accf4813abff4f"}
    assert wire.packed_bytes(0) == 0 and wire.packed_bytes(1) == 8 and wire.packed_bytes(8) == 8
    assert wire.reply_size(limit, wire.MAX_METADATA) == wire.MAX_REPLY
    req = "<6Q"
    # Exercise every JSON character class, paired and unpaired surrogates, nested
    # delimiters and the widths of non-string primitives against the standard encoder.
    escaped = ''.join(chr(i) for i in range(129)) + "\uffff\U00010000\ud83d\ude00\ud800"
    observation = {escaped: ["", (), {}, None, False, True, 0, -18446744073709551615, escaped]}
    value = {"document": DOCUMENT, "profile": PROFILE, "observation": observation}
    encoded = json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")
    assert wire.metadata_bytes(DOCUMENT, PROFILE, observation, len(encoded)) == encoded
    with patch.object(wire.json, "JSONEncoder", side_effect=AssertionError("allocated encoder before size check")):
        excess = refuse(lambda: wire.metadata_bytes(DOCUMENT, PROFILE, observation, len(encoded) - 1),
                        "SH2WireBudget", "encoded metadata length")
    return {
        "maxRaw": largest,
        "simultaneousMaximum": maximum,
        "maximumReply": wire.MAX_REPLY,
        "overRaw": refuse(lambda: wire.exchange(fd, b"x" * (limit + 1), **OPTIONS), "SH2WireBudget"),
        "overMetadata": refuse(lambda: wire.exchange(fd, b"", **OPTIONS, metadata_limit=1), "SH2WireBudget"),
        "escapedMetadata": {"exactBytes": len(encoded), "sha256": digest(encoded),
                            "oneByteOver": excess, "encoderCallsOnRefusal": 0},
        "overReply": refuse(lambda: wire.reply_size(limit, wire.MAX_METADATA, wire.MAX_REPLY - 1), "SH2WireBudget"),
        "multiplication": refuse(lambda: wire.packed_bytes(wire.U64_MAX), "SH2WireSizeOverflow"),
        "addition": refuse(lambda: wire.reply_size(wire.U64_MAX - 7, 0), "SH2WireSizeOverflow"),
        "nativeOversized": direct(fd, struct.pack(req, wire.REQUEST, 1, limit, 10, limit + 1, 0), 66),
        "nativeBudget": direct(fd, struct.pack(req, wire.REQUEST, 1, 3, 10, 4, 0), 66),
        "nativeBadLimit": direct(fd, struct.pack(req, wire.REQUEST, 1, limit + 1, 10, 0, 0), 66),
    }


def wire_cases(fd):
    raw = b"fragmented"
    request, expected, _ = wire.prepare(raw, DOCUMENT, PROFILE, OBSERVATION, wire.MAX_RAW, wire.MAX_METADATA,
                                        wire.MAX_REPLY)
    with patch.object(wire, "CHUNK", 3):
        short = wire.exchange(fd, raw, **OPTIONS)
    assert short["rawHash"] == digest(raw)
    # Hand-formed transcript, independent of the host frame constructor. Three
    # input octets occupy the low bytes of the first little-endian word.
    sample = struct.pack("<9Q", 1397248562, 1, 10, 10, 3, 2, 0xFF0080, 0x7D7B, 1397248564)
    reply = struct.pack("<7Q", 1397248563, 1, 3, 2, 0xFF0080, 0x7D7B, 1397248565)
    known = subprocess.run([f"/proc/self/fd/{fd}"], pass_fds=(fd,), input=sample, capture_output=True,
                           timeout=5, cwd="/", env={})
    assert known.returncode == 0 and known.stdout == reply and not known.stderr
    result = {"fragments": {"maximumReadOrWrite": 3, "receipt": short},
              "manualTranscript": {"requestHex": sample.hex(), "expectedHex": reply.hex(),
                                   "actualHex": known.stdout.hex(), "exit": known.returncode},
              "unknownVersion": direct(fd, struct.pack("<2Q", wire.REQUEST, 2), 65),
              "partialWord": direct(fd, request[:-1], 64),
              "missingWord": direct(fd, request[:-8], 64),
              "badTerminator": direct(fd, request[:-8] + bytes(8), 65),
              "trailingWord": direct(fd, request + bytes(8), 65)}

    def compare_output(data, code):
        # A controlled peer supplies a recorded response with one independent
        # fault. The admission path never accepts this peer as a component.
        with subprocess.Popen([sys.executable, "-c",
                               "import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))",
                               data.hex()], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0) as peer:
            return refuse(lambda: wire.pump(peer, request, expected, monotonic() + 5), code)

    changed = bytearray(expected)
    changed[32] ^= 1
    result["changedReplyByte"] = compare_output(changed, "SH2WireMismatch")
    result["truncatedReply"] = compare_output(expected[:-1], "SH2WireReplyLength")
    result["oversizedReply"] = compare_output(expected + b"x", "SH2WireReplyLength")

    # Deliver actual signals to the single test invocation. The host still
    # starts the admitted ELF, owns all three pipes and reaps this exact PID.
    spawn = subprocess.Popen
    for label, sig, timeout, code in (("crash", signal.SIGKILL, 5, "SH2WireExit"),
                                      ("suspended", signal.SIGSTOP, 0.1, "SH2WireTimeout")):
        child = []

        def launch(*args, **kwargs):
            process = spawn(*args, **kwargs)
            child.append(process)
            process.send_signal(sig)
            return process

        with patch.object(wire.subprocess, "Popen", launch):
            record = refuse(lambda: wire.exchange(fd, raw, **OPTIONS, timeout=timeout), code,
                            -signal.SIGKILL if label == "crash" else None)
        assert len(child) == 1 and child[0].returncode is not None
        assert all(stream.closed for stream in (child[0].stdin, child[0].stdout, child[0].stderr))
        record["reaped"] = True
        result[label] = record
    result["nextRequest"] = wire.exchange(fd, raw, **OPTIONS)
    assert short == result["nextRequest"]
    return result


def qualify_wire(fd):
    before = len(os.listdir("/proc/self/fd"))
    raw = (ROOT/"examples/physical-memory/map.cj1").read_bytes()
    results = {"T1": image_cases(fd, raw), "T4": budget_cases(fd), "T5": wire_cases(fd)}
    assert len(os.listdir("/proc/self/fd")) == before
    return {**results, "descriptorBalance": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", type=Path)
    args = parser.parse_args()
    from sh2_admission import admitted_component
    with admitted_component(args.component) as (descriptor, _authority):
        print(json.dumps(qualify_wire(descriptor), sort_keys=True))
