"""W8.3 finite protocol, diagnostic and repeatability tests for the published UIntToken ELF."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import FunctionType, SimpleNamespace

import cj1
import migration_contract as wire
import native_cj1 as w82
from cj1_validation_identity import ROOT, sha, verified_worker
from native.cj1 import host
from native_cj1_branches import SOURCE, observe_token
from w1 import wire as frontend

SCRIPT = Path(__file__).resolve()
ERROR = "IntegerRange"


def check(condition, detail):
    if not condition:
        raise AssertionError(detail)


def stable(attempt):
    return {name: attempt[name] for name in (
        "status", "value", "reason", "requestHash", "responseHex", "responseHash",
        "exitCode", "signal", "stderrHex")}


def trace_cases(worker):
    package = json.loads(SOURCE.read_bytes())
    # Number of loop byte reads (excludes the leading-zero precheck), multiplies and adds.
    cases = [
        ("x17", "lexicalFailure", 1, 0, 0),
        ("1x7", "lexicalFailure", 2, 1, 1),
        ("17x", "lexicalFailure", 3, 2, 2),
        ("1/", "lexicalFailure", 2, 1, 1),
        ("00", "lexicalFailure", 0, 0, 0),
        ("", "lexicalFailure", 0, 0, 0),
        ("5000000000", "productFailure", 10, 10, 9),
        ("4294967296", "sumFailure", 10, 10, 10),
        ("4294967295", "returnValue", 10, 10, 10),
        ("0", "returnValue", 1, 1, 1),
    ]
    rows = []
    for token, edge, reads, mul, add in cases:
        result, nodes, first_failure = observe_token(package, token)
        counts = {name: nodes.count(name) for name in ("readByte", "product10", "accumulated")}
        check(tuple(counts.values()) == (reads, mul, add), (token, counts))
        actual_edges = [n for n in nodes if n in ("lexicalFailure", "productFailure", "sumFailure", "returnValue")]
        check(actual_edges == [edge], (token, actual_edges))
        if edge != "returnValue":
            check(nodes[nodes.index(edge):] == [edge, "error", "returnError"], (token, nodes))
        if edge in ("productFailure", "sumFailure"):
            required_site = "product10" if edge == "productFailure" else "accumulated"
            check(first_failure["node"] == required_site and first_failure["error"] == "Overflow", first_failure)
        expected = w82.numeric_oracle(token)
        python_result = w82.python_result(token)
        actual = stable(worker.exchange(wire.request(token)))
        check(result == {"tag": int(expected == ERROR), "value": 0 if expected == ERROR else expected}
              and python_result == expected and actual["responseHex"] == wire.response(expected).hex()
              and actual["status"] == ("IntegerRange" if expected == ERROR else "Ok")
              and actual["exitCode"] == 0 and not actual["stderrHex"], (token, result, actual))
        rows.append({"token": token, "sourceModelEdge": edge, "sourceModelFirstArithmeticError": first_failure,
                     "sourceModelCounts": counts, "sourceModelNodeVisits": nodes,
                     "sourceModelResult": result, "pythonResult": python_result, "decimalOracle": expected,
                     "nativeWire": actual})
    return rows


def decoder_result(decode, data):
    try:
        value = decode(data, frontend.Where().at("document"))
    except frontend.Failure as failure:
        return failure.report()
    return {"status": "Accepted", "value": value}


def with_globals(function, **bindings):
    # Share the exact production function bytecode. Its test-only global bindings live
    # in a private dictionary, so another call to the original decoder remains untouched.
    return FunctionType(function.__code__, function.__globals__ | bindings, function.__name__,
                        function.__defaults__, function.__closure__)


def baseline_tokens(data):
    tokens = []
    original = sys.getprofile()

    def witness(frame, event, result):
        if event == "call" and frame.f_code is cj1.integer.__code__:
            tokens.append(frame.f_locals["token"])

    sys.setprofile(witness)
    try:
        observation = decoder_result(frontend.decode, data)
    finally:
        sys.setprofile(original)
    return observation, tokens


def decoder_trials(worker):
    program = ROOT / "w5/examples/F-modules.cj1"
    documents = [
        ("small-valid", b'{"n":[0,1,4294967295]}', "Accepted", ["0", "1", "4294967295"]),
        ("leading-zero", b'[01]', "Rejected", ["0"]),
        ("negative", b'{"n":-1}', "Rejected", ["-1"]),
        ("above-limit", b'[7,4294967296,8]', "Rejected", ["7", "4294967296"]),
        ("ten-digit-product-overflow", b'[5000000000]', "Rejected", ["5000000000"]),
        ("long-token", b'[99999999999999999]', "Rejected", ["99999999999999999"]),
        ("lexically-incomplete-json", b'[1x7]', "Rejected", ["1"]),
        ("float-callback", b'[1.0]', "Rejected", []),
        ("exponent-callback", b'[1e2]', "Rejected", []),
        ("quoted-token", b'{"n":"1x7"}', "Accepted", []),
        ("duplicate-key", b'{"n":1,"n":2}', "Rejected", ["1", "2"]),
        ("invalid-utf8", b'[\xff]', "Rejected", []),
        ("F-modules", program.read_bytes(), "Accepted", None),
    ]
    rows = []
    for label, raw, status, expected_calls in documents:
        baseline, called = baseline_tokens(raw)
        check(baseline["status"] == status and (expected_calls is None or called == expected_calls),
              (label, baseline, called))
        replayed = []

        def test_callback(token):
            actual = stable(worker.exchange(wire.request(token)))
            replayed.append({"token": token, "nativeWire": actual})
            expected = w82.numeric_oracle(token)
            check(actual["exitCode"] == 0 and not actual["stderrHex"] and
                  actual["responseHex"] == wire.response(expected).hex(), (label, token, actual))
            if actual["status"] == ERROR:
                raise ValueError(ERROR)
            check(actual["status"] == "Ok", (label, token, actual))
            return actual["value"]

        cj1_test = with_globals(cj1.decode, integer=test_callback)
        boundary_test = with_globals(frontend.decode, cj1=SimpleNamespace(decode=cj1_test))
        candidate = decoder_result(boundary_test, raw)
        check(baseline == candidate and called == [call["token"] for call in replayed],
              (label, baseline, candidate, called, replayed))
        if label == "F-modules":
            check(bool(called), "F-modules did not call integer")
            # Preserve an exact digest of the accepted trees plus all callback observations.
            baseline = {"status": status, "valueHash": sha(cj1.wire(baseline["value"]))}
            candidate = {"status": status, "valueHash": sha(cj1.wire(candidate["value"]))}
        rows.append({"case": label, "documentHex": raw.hex() if label != "F-modules" else None,
                     "fixture": program.relative_to(ROOT).as_posix() if label == "F-modules" else None,
                     "documentHash": sha(raw), "bootstrap": baseline, "testProjection": candidate,
                     "bootstrapTokens": called, "nativeCallbacks": replayed})
    return rows


def supplied_reply(request, reply, exit_code):
    # A finite intentionally faulty child. Use the ordinary bounded host transport.
    command = [sys.executable, "-B", str(SCRIPT), "--peer", reply.hex(), str(exit_code)]
    return stable(host._exchange(command, request))


def wire_trials(worker, work):
    valid = wire.request("16909060")
    ok = stable(worker.exchange(valid))
    check((ok["value"], ok["exitCode"], ok["stderrHex"], ok["responseHex"]) ==
          (16909060, 0, "", "413852530101000004030201"), ok)
    # Response U32 is the only multibyte scalar on the wire. Byte-swapping a valid
    # scalar still yields a valid frame; its numeric value must fail semantic comparison.
    wrong_order = bytes.fromhex("413852530101000001020304")
    swapped = supplied_reply(valid, wrong_order, 0)
    check(swapped["status"] == "Ok" and swapped["value"] == 0x04030201
          and swapped["responseHex"] != ok["responseHex"], swapped)
    unknown_exit = supplied_reply(valid, b"", 73)
    check((unknown_exit["status"], unknown_exit["reason"], unknown_exit["exitCode"]) ==
          ("Unknown", "WorkerFailure", 73), unknown_exit)
    # Re-exercise the established hostile-peer, split-transfer and malformed-frame
    # fixtures unchanged. Every deployed image is selected and hash-checked first.
    check(sha(w82.WORKER.read_bytes()) == worker.identity["ELFHash"], "raw worker identity")
    requests = w82.malformed_requests()
    transport = w82.real_transport(work)
    faults = w82.faults(work)
    check(sha(w82.WORKER.read_bytes()) == worker.identity["ELFHash"], "raw worker changed")
    return {"validRequest": valid.hex(), "validObservation": ok, "malformedRequests": requests,
            "realIO": transport, "controlledPeers": faults,
            "swappedEndianPeer": {"responseHex": wrong_order.hex(), "observation": swapped,
                                  "expectedU32": w82.numeric_oracle("16909060"),
                                  "semanticMismatchDetected": True},
            "unexpectedExit": unknown_exit}


def run(output):
    with verified_worker() as worker, tempfile.TemporaryDirectory(prefix="aura-w83-protocol-") as directory:
        work = Path(directory)
        traces = trace_cases(worker)
        payload = json.dumps(traces, sort_keys=True, separators=(",", ":")).encode()
        repeat = []
        for seed in ("0", "173", "305419896"):
            cwd = work / ("cwd-" + seed)
            cwd.mkdir()
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--observe"], cwd=cwd,
                                 env=os.environ | {"PYTHONHASHSEED": seed},
                                 capture_output=True, timeout=90, check=True)
            check(run.stdout == payload and not run.stderr, ("seed/cwd", seed, run.stderr))
            repeat.append({"seed": seed, "cwd": cwd.name, "observationHash": sha(run.stdout),
                           "cases": len(traces)})
        report = {
            "status": "Accepted", "format": "AURA.W8.3.ProtocolObservations/1", "identity": worker.identity,
            "sources": {path: sha((ROOT / path).read_bytes()) for path in (
                "tests/differential_cj1_protocol.py", "tests/native_cj1.py", "tests/native_cj1_branches.py",
                "tests/native_cj1_io.c", "tests/migration_contract.py", "native/cj1/host.py",
                "tests/cj1_validation_identity.py", "w1/wire.py", "w7/oracle.py", "w6/oracle.py")},
            "traceScope": "Ordered visits in the W7 interpreter of the unchanged AURA function. "
                          "Wire values come from fresh processes executing the qualified ELF.",
            "traces": traces, "repeatability": repeat, "wire": wire_trials(worker, work),
            "decoderScope": "Unchanged W1 and CJ1 bytecode. Original decoder and callback observed directly. "
                            "An isolated test binding compares the native callback with the same downstream logic.",
            "decoder": decoder_trials(worker),
        }
    output.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2).encode() + b"\n"
    output.write_bytes(data)
    print("Accepted", len(traces), len(report["decoder"]), sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--observe", action="store_true")
    group.add_argument("--peer", nargs=2)
    args = parser.parse_args()
    if args.observe:
        with verified_worker() as selected:
            sys.stdout.buffer.write(json.dumps(trace_cases(selected), sort_keys=True, separators=(",", ":")).encode())
    elif args.peer:
        sys.stdin.buffer.read()
        sys.stdout.buffer.write(bytes.fromhex(args.peer[0]))
        sys.exit(int(args.peer[1]))
    else:
        run(args.output)
