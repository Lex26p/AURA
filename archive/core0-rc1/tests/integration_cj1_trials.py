"""W8.4 Linux integration acceptance. Observe the W1 decoder and both providers."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).resolve()


def peer_action(args):
    """Fault-only helper. Start before loading the compiler and its schema dependencies."""
    case, *rest = args
    if case == "closed-stdin":
        os.close(0)
        Path(rest[0]).touch()
        time.sleep(12)
    elif case in ("sigpipe", "stdout-error"):
        if case == "sigpipe":
            reader, writer = os.pipe()
            os.close(reader)
            os.dup2(writer, 1)
            os.close(writer)
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
        else:
            reader = os.open(os.devnull, os.O_RDONLY)
            os.dup2(reader, 1)
            os.close(reader)
        os.execv(rest[0], [rest[0]])
    else:
        sys.stdin.buffer.read()
        if case == "timeout":
            time.sleep(12)
        elif case == "different-value":
            os.write(1, bytes.fromhex("413852530101000002000000"))
        else:
            raise AssertionError(case)


if __name__ == "__main__" and sys.argv[1:2] == ["--peer"]:
    peer_action(sys.argv[2:])
    sys.exit(0)

sys.path.insert(0, str(ROOT))
from w1 import wire as frontend
import cj1
import migration_contract as wire
from native_cj1 import numeric_oracle
from native.cj1 import decoder, host, provider

REFERENCE = cj1.integer.__code__
ROOT_VALIDATE = cj1.validate.__code__
REGISTRY = "manifests/migration.json"
RECEIPT = "evidence/bootstrap/w8.2-component.json"
QUALIFICATION = "evidence/bootstrap/w8.3/validation.json"
IMAGE = "evidence/bootstrap/w8.2/worker"
FIXTURE = "fixtures/migration/cj1-uint-token-w8.4.json"
MODES = ("bootstrap", "native", "compare")
REQUIRED = set("""ComparisonID ComponentID ComponentVersion InputHash InputBytesHash
PythonResult AURAResult PythonError AURAError PythonDuration AURADuration WireResponse
ExitCode MatchStatus ValidationID RevisionID ELFHash""".split())


def check(condition, details):
    if not condition:
        raise AssertionError(details)


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def packed(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def load(path):
    return json.loads(path.read_bytes())


def accepted(value):
    return {"status": "Accepted", "valueHash": sha(cj1.wire(value))}


def observe(raw):
    try:
        return accepted(frontend.decode(raw, frontend.Where().at("document")))
    except frontend.Failure as exc:
        return exc.report()


def documents(fixture):
    previous = load(ROOT / fixture["historicalDocuments"])
    received = load(ROOT / QUALIFICATION)
    check(sha((ROOT / fixture["historicalDocuments"]).read_bytes()) == received["evidence"]["protocol.json"],
          "W8.3 decoder evidence digest")
    for row in previous["decoder"]:
        raw = (ROOT / row["fixture"]).read_bytes() if row["fixture"] else bytes.fromhex(row["documentHex"])
        check(sha(raw) == row["documentHash"], row["case"])
        expected = row["bootstrap"]
        if "value" in expected:
            expected = accepted(expected["value"])
        yield row["case"], raw, row["bootstrapTokens"], expected
    for row in fixture["documents"]:
        if "rangeCount" in row:
            value = list(range(row["rangeCount"]))
            raw, tokens = packed(value), list(map(str, value))
        elif "stringCount" in row:
            value = {"texts": ["x" * row["stringLength"]] * row["stringCount"], "n": 1}
            raw, tokens = packed(value), ["1"]
        else:
            raw, tokens = row["json"].encode(), row["tokens"]
            value = json.loads(raw)
        if "error" in row:
            expected = next(r["bootstrap"] for r in previous["decoder"] if r["case"] == "above-limit")
            check(expected["diagnostic"]["actual"] == row["error"], row["case"])
        else:
            expected = accepted(value)
        yield row["case"], raw, tokens, expected


@contextmanager
def witnesses():
    """Count original callback invocations, root validations and physical child launches."""
    evidence = {"pythonTokens": [], "validations": 0, "launchAttempts": 0, "pids": []}
    original = subprocess.Popen

    def popen(*args, **kwargs):
        evidence["launchAttempts"] += 1
        process = original(*args, **kwargs)
        evidence["pids"].append(process.pid)
        return process

    def profile(frame, event, _):
        if event == "call":
            if frame.f_code is REFERENCE:
                evidence["pythonTokens"].append(frame.f_locals["token"])
            elif frame.f_code is ROOT_VALIDATE and frame.f_locals["depth"] == 0:
                evidence["validations"] += 1

    old = sys.getprofile()
    with patch.object(subprocess, "Popen", popen):
        sys.setprofile(profile)
        try:
            yield evidence
        finally:
            sys.setprofile(old)


def physically_reaped(pids):
    # waitpid raises ECHILD after Popen.wait; an existing /proc/<pid> may be recycled.
    for pid in pids:
        try:
            status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            continue
        raise AssertionError(("worker left running or unreaped", pid, status))


def trial(mode, raw, log):
    route = None
    with witnesses() as counts:
        try:
            with decoder.configured_decoder(mode, log_path=log if mode == "compare" else None) as route:
                result = observe(raw)
        except provider.ProviderError as exc:
            result = {"status": "ProviderError", "code": exc.code, "detail": exc.detail}
    physically_reaped(counts["pids"])
    summary = route.summary() if route is not None else None
    rows = [json.loads(line) for line in log.read_bytes().splitlines()] if log.exists() else []
    if log.exists():
        log.unlink()
    return result, counts, summary, rows


def check_record(row, token):
    data = token.encode()
    check(REQUIRED.issubset(row) and row["ComponentID"] == "cj1-uint-token", row)
    check(row["InputBytesHash"] == sha(data)
          and row["InputHash"] == sha(b"AURA.CJ1.UIntToken/1\0" + data), (token, row))
    stable = {k: v for k, v in row.items() if k not in ("ComparisonID", "PythonDuration", "AURADuration")}
    check(row["ComparisonID"] == sha(packed(stable)), ("comparison ID", row))
    check(all(type(row[k]) is int and row[k] >= 0 for k in ("PythonDuration", "AURADuration")), row)
    value = numeric_oracle(token)
    error = value if value == "IntegerRange" else None
    check((row["PythonResult"], row["PythonError"]) == (None if error else value, error), row)


def healthy(fixture, work, journal):
    results = []
    image_hash = sha((ROOT / IMAGE).read_bytes())
    validation_id = load(ROOT / QUALIFICATION)["validationID"]
    revision_id = load(ROOT / RECEIPT)["SourceRevision"]
    for label, raw, tokens, expected in documents(fixture):
        modes = {}
        for mode in MODES:
            result, obs, route, rows = trial(mode, raw, work / "observe.jsonl")
            python_tokens = tokens if mode != "native" else []
            processes = 0 if mode == "bootstrap" else len(tokens)
            check(result == expected, (label, mode, result, expected))
            check(obs["pythonTokens"] == python_tokens and obs["launchAttempts"] == len(obs["pids"]) == processes,
                  (label, mode, obs, tokens))
            check(obs["validations"] == int(expected["status"] == "Accepted"), (label, mode, obs))
            check(route["tokens"] == len(tokens) and route["pythonCalls"] == len(python_tokens)
                  and route["nativeProcesses"] == processes, (label, mode, route))
            check(len(rows) == (len(tokens) if mode == "compare" else 0), (label, mode, rows))
            for token, row in zip(tokens, rows):
                check_record(row, token)
                check(row["WireResponse"] == wire.response(numeric_oracle(token)).hex()
                      and row["AURAResult"] == row["PythonResult"] and row["AURAError"] == row["PythonError"]
                      and row["MatchStatus"] == "Match" and row["ExitCode"] == 0, (label, token, row))
                check(row["ELFHash"] == image_hash and row["ValidationID"] == validation_id
                      and row["RevisionID"] == revision_id, row)
            modes[mode] = {"result": result, "originalPythonCalls": len(python_tokens),
                           "launchedProcesses": processes, "rootValidations": obs["validations"],
                           "journal": append_rows(journal, rows)}
        results.append({"case": label, "inputHash": sha(raw), "inputLength": len(raw),
                        "expectedTokens": tokens, "modes": modes})
    return results


def append_rows(journal, rows):
    """Keep actual provider records intact. Cases point to their 1-based JSONL spans."""
    start = len(journal) + 1
    journal.extend(rows)
    return {"firstLine": start, "count": len(rows)} if rows else None


def private_identity(root):
    paths = [REGISTRY, RECEIPT, QUALIFICATION, IMAGE]
    integration = "evidence/bootstrap/w8.4/integration.json"
    if (ROOT / integration).is_file():
        paths.append(integration)
    for rel in paths:
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dest)


IDENTITY_FAULTS = {"missing-elf", "substituted-elf", "wrong-manifest", "wrong-validation-id", "wrong-protocol"}


def break_identity(case, root):
    private_identity(root)
    reg = load(root / REGISTRY)
    selected = next(row for row in reg["components"] if row["ComponentID"] == "cj1-uint-token")
    if case == "missing-elf":
        (root / IMAGE).unlink()
    elif case == "substituted-elf":
        (root / IMAGE).write_bytes((root / IMAGE).read_bytes() + b"changed")
    elif case == "wrong-manifest":
        reg["components"].append(selected.copy())
    elif case == "wrong-validation-id":
        selected["ValidationID"] = "sha256:" + "0" * 64
    elif case == "wrong-protocol":
        receipt = load(root / RECEIPT)
        receipt["ProtocolVersion"] = 2
        (root / RECEIPT).write_bytes(packed(receipt))
        selected["nativeBuild"]["sha256"] = sha(packed(receipt))
    (root / REGISTRY).write_bytes(packed(reg))


def faulty_exchange(case, work, outcomes):
    """Inject faults at the process boundary only. Never register a test image as qualified."""
    real_exchange = host._exchange

    def exchange(args, frame, *, pass_fds):
        check(len(pass_fds) == 1 and args == [f"/proc/self/fd/{pass_fds[0]}"], ("pinned launch", args))
        if case == "start-failure":
            cmd = [str(work / "missing-process")]
        elif case in ("short", "extra", "tag", "signal", "stderr-overflow", "cpu-limit"):
            cmd = [sys.executable, "-B", str(ROOT / "tests/native_cj1.py"), "--peer", case]
        elif case == "wire-only":
            cmd = args
        else:
            cmd = [sys.executable, "-B", str(SCRIPT), "--peer", case]
            if case in ("sigpipe", "stdout-error"):
                cmd.append(args[0])
            elif case == "closed-stdin":
                marker = work / "closed-fd"
                marker.unlink(missing_ok=True)
                cmd.append(str(marker))
        with ExitStack() as stack:
            if case == "closed-stdin":
                write = os.write

                def after_close(fd, data):
                    deadline = time.monotonic() + 4
                    while not marker.exists():
                        check(time.monotonic() < deadline, "stdin fault setup expired")
                        time.sleep(.005)
                    return write(fd, data)

                stack.enter_context(patch.object(host.os, "write", after_close))
            observed = real_exchange(cmd, frame, pass_fds=pass_fds)
        if case == "wire-only":
            # Simulate an inconsistent host observation: decoded value still 1, bytes say 2.
            observed["responseHex"] = wire.response(2).hex()
            observed["responseHash"] = sha(wire.response(2))
        summary = {key: observed[key] for key in ("status", "reason", "value", "exitCode", "signal",
                                                   "responseHex", "elapsedNs")}
        summary["stderrBytes"] = len(bytes.fromhex(observed["stderrHex"]))
        outcomes.append(summary)
        return observed

    return exchange


def fault_trials(fixture, work, journal):
    result = []
    raw = fixture["faultInput"].encode()
    for case, expected_error in fixture["faults"]:
        identity = case in IDENTITY_FAULTS
        with ExitStack() as stack:
            attempts = []
            if identity:
                private = work / case
                break_identity(case, private)
                stack.enter_context(patch.object(provider, "ROOT", private))
            else:
                stack.enter_context(patch.object(host, "_exchange", faulty_exchange(case, work, attempts)))
            by_mode = {}
            for mode in MODES:
                attempts.clear()
                got, obs, route, rows = trial(mode, raw, work / "fault.jsonl")
                physical = int(mode != "bootstrap" and not identity and case != "start-failure")
                check(len(obs["pids"]) == physical, (case, mode, obs))
                check(obs["launchAttempts"] == int(mode != "bootstrap" and not identity), (case, mode, obs))
                check(obs["pythonTokens"] == ([] if mode == "native" else ["1"]), (case, mode, obs))
                if mode != "native":
                    check(got == accepted([1]), (case, mode, got))
                elif case == "different-value":
                    check(got == accepted([2]), (case, mode, got))
                else:
                    check(got["status"] == "ProviderError" and got["code"] == expected_error, (case, mode, got))
                check(obs["validations"] == int(got["status"] == "Accepted"), (case, mode, obs))
                check(len(rows) == int(mode == "compare"), (case, mode, rows))
                if rows:
                    row = rows[0]
                    check_record(row, "1")
                    check(row["MatchStatus"] == "Mismatch" and row.get("Counterexample") is not None, (case, row))
                    check(row["AURAError"] == (None if case == "different-value" else expected_error), (case, row))
                    if identity:
                        check(row["WireResponse"] is None and row["ExitCode"] is None, (case, row))
                    if case == "different-value":
                        check(row["AURAResult"] == 2 and row["WireResponse"] == wire.response(2).hex(), row)
                if attempts:
                    attempt, = attempts
                    if case in ("signal", "sigpipe", "cpu-limit"):
                        expected_signal = {"signal": signal.SIGTERM, "sigpipe": signal.SIGPIPE,
                                           "cpu-limit": signal.SIGXCPU}[case]
                        check(attempt["signal"] == expected_signal, (case, attempt))
                    if case == "stdout-error":
                        check(attempt["exitCode"] == 70, attempt)
                    if case == "timeout":
                        check(4_850_000_000 <= attempt["elapsedNs"] < 9_000_000_000, attempt)
                    if case == "stderr-overflow":
                        check(attempt["stderrBytes"] == 4096, attempt)
                by_mode[mode] = {"result": got, "originalPythonCalls": len(obs["pythonTokens"]),
                                 "launchedProcesses": physical, "rootValidations": obs["validations"],
                                 "launchAttempts": obs["launchAttempts"], "transport": attempts.copy(),
                                 "journal": append_rows(journal, rows)}
            result.append({"case": case, "faultSource": fault_source(case), "modes": by_mode})
    return result


def fault_source(case):
    if case in IDENTITY_FAULTS:
        return "modified fixture in private checkout of registration and qualified artifacts"
    if case in ("sigpipe", "stdout-error"):
        return "qualified sealed ELF with test-controlled output descriptor"
    if case == "start-failure":
        return "nonexistent executable supplied at transport seam"
    return "controlled child in bounded host transport"


def seal_trial(work):
    root = work / "seal-trial"
    private_identity(root)
    source = root / IMAGE
    image_hash = sha(source.read_bytes())
    evidence = []
    real_exchange = host._exchange
    expected_seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL

    def inspect(argv, frame, *, pass_fds):
        fd, = pass_fds
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        current = sha(os.pread(fd, os.fstat(fd).st_size, 0))
        check(seals & expected_seals == expected_seals and current == image_hash, (seals, current))
        check(sha(source.read_bytes()) != image_hash and argv == [f"/proc/self/fd/{fd}"], argv)
        result = real_exchange(argv, frame, pass_fds=pass_fds)
        evidence.append({"sealBits": seals, "executedHash": current, "response": result["responseHex"]})
        return result

    with patch.object(provider, "ROOT", root), patch.object(host, "_exchange", inspect):
        with decoder.configured_decoder("native"):
            replacement = source.with_name("replacement")
            replacement.write_bytes(b"replacement after verification")
            os.replace(replacement, source)
            check(observe(b"[1,2]") == accepted([1, 2]), "sealed worker result")
        got, counts, _, _ = trial("native", b"[1]", work / "seal-unused.jsonl")
        check(got["code"] == "IdentityMismatch" and counts["launchAttempts"] == 0, (got, counts))
    check(len(evidence) == 2, evidence)
    return {"qualifiedImage": image_hash, "replacementHash": sha(source.read_bytes()),
            "callsAfterReplacement": evidence, "nextScope": got, "nextScopeLaunchAttempts": 0}


def additional(fixture, work, journal):
    log = work / "controls.jsonl"
    raw = fixture["pythonRejectionControl"].encode()
    baseline = observe(raw)
    with patch.object(host, "_exchange", faulty_exchange("different-value", work, [])):
        result, calls, _, rows = trial("compare", raw, log)
        check(result == baseline and calls["pythonTokens"] == ["4294967296"], (result, baseline, calls))
        row, = rows
        check_record(row, "4294967296")
        check(row["MatchStatus"] == "Mismatch" and row["AURAResult"] == 2
              and row["Counterexample"]["token"] == "4294967296", row)
        python_error = {"result": result, "journal": append_rows(journal, rows)}
    with patch.object(host, "_exchange", faulty_exchange("wire-only", work, [])):
        result, _, _, rows = trial("compare", b"[1]", log)
        row, = rows
        check_record(row, "1")
        check(result == accepted([1]) and row["MatchStatus"] == "Mismatch" and
              row["PythonResult"] == row["AURAResult"] == 1 and
              row["WireResponse"] != row["ExpectedWireResponse"], row)
        inconsistent_wire = {"result": result, "journal": append_rows(journal, rows)}

    # Exercise append across two new contexts on the same file. Timings may differ.
    for _ in range(2):
        with decoder.configured_decoder("compare", log_path=log):
            check(observe(b"[1]") == accepted([1]), "commit")
    rows = [json.loads(line) for line in log.read_bytes().splitlines()]
    check(len(rows) == 2 and rows[0]["ComparisonID"] == rows[1]["ComparisonID"], rows)
    for row in rows:
        check_record(row, "1")
    repeat = append_rows(journal, rows)
    errors = []
    for mode, version in [("not-a-provider", 1), ("native", 2), ("compare", True)]:
        with witnesses() as counts:
            try:
                with decoder.configured_decoder(mode, version=version, log_path=work / "invalid.jsonl"):
                    raise AssertionError((mode, version, "accepted"))
            except provider.ProviderError as exc:
                check(exc.code == "InvalidConfiguration", (exc.code, exc.detail))
                errors.append({"mode": mode, "version": version, "code": exc.code})
        check(counts["launchAttempts"] == 0, counts)
    with patch.dict(os.environ, {"AURA_CJ1_IMPLEMENTATION": "native", "CJ1_IMPLEMENTATION": "compare"}):
        with witnesses() as counts, decoder.configured_decoder() as route:
            check(observe(b"[1]") == accepted([1]), "default")
        check(route.summary()["mode"] == "bootstrap" and counts["launchAttempts"] == 0
              and counts["pythonTokens"] == ["1"], counts)
    bad_files = {}
    for label, target in (("manifest-fifo", REGISTRY), ("image-fifo", IMAGE), ("journal-fifo", None)):
        private = work / label
        private_identity(private)
        fifo = private / (target or "log")
        fifo.unlink(missing_ok=True)
        os.mkfifo(fifo)
        # A blocking open on a FIFO with no writer must fail this test promptly.
        def alarm(signum, frame):
            raise AssertionError(("blocked reading FIFO", label))

        previous = signal.signal(signal.SIGALRM, alarm)
        signal.alarm(5)
        try:
            with witnesses() as counts, patch.object(provider, "ROOT", private):
                try:
                    with decoder.configured_decoder("native" if target else "compare", log_path=fifo):
                        raise AssertionError(("unexpectedly accepted", label))
                except provider.ProviderError as exc:
                    expected = "IdentityMismatch" if target else "InvalidConfiguration"
                    check(exc.code == expected and counts["launchAttempts"] == 0, (label, exc, counts))
                    bad_files[label] = exc.code
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
    return {"preservedPythonRejection": python_error, "sameDecodedValueDifferentBytes": inconsistent_wire,
            "persistentRepeat": repeat, "invalidConfiguration": errors, "unopenedFifos": bad_files,
            "defaultUnderEnvironment": "bootstrap"}


def run(directory):
    fixture = load(ROOT / FIXTURE)
    journal = []
    with tempfile.TemporaryDirectory(prefix="aura-w84-decoder-trials-") as tmp:
        work = Path(tmp)
        healthy_rows = healthy(fixture, work, journal)
        faults = fault_trials(fixture, work, journal)
        seal = seal_trial(work)
        controls = additional(fixture, work, journal)
    directory.mkdir(parents=True, exist_ok=True)
    # Keep the field order and ASCII serialization emitted by the provider journal.
    logs = b"".join(json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n" for record in journal)
    (directory / "comparisons.jsonl").write_bytes(logs)
    report = {
        "format": "AURA.W8.4.IntegrationTrials/1", "status": "Accepted",
        "boundary": "w1.wire.decode -> tests/cj1.py decode -> selected parse_int",
        "oracle": "W8.3 Decimal numeric_oracle plus archived W1 decoder values and complete diagnostics",
        "sources": {path: sha((ROOT / path).read_bytes()) for path in
                    (FIXTURE, fixture["historicalDocuments"], "tests/integration_cj1_trials.py",
                     "tests/migration_contract.py", "tests/native_cj1.py", "w1/wire.py", "tests/cj1.py",
                     "native/cj1/host.py", "native/cj1/provider.py", "native/cj1/qualified.py",
                     "native/cj1/decoder.py", RECEIPT, QUALIFICATION, IMAGE)},
        "comparisonLog": {"path": "comparisons.jsonl", "count": len(journal), "sha256": sha(logs),
                          "matches": sum(r["MatchStatus"] == "Match" for r in journal),
                          "mismatches": sum(r["MatchStatus"] == "Mismatch" for r in journal)},
        "documents": healthy_rows, "faults": faults, "sealedImage": seal, "controls": controls,
    }
    (directory / "integration-trials.json").write_bytes(json.dumps(report, sort_keys=True,
        ensure_ascii=False, indent=2).encode() + b"\n")
    print("Accepted", len(healthy_rows), "documents x3,", len(faults), "faults x3,", len(journal), "comparisons")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="directory for integration-trials.json and comparisons.jsonl")
    args = parser.parse_args()
    run(args.output)
