"""Finite W8.2 worker acceptance and measurements. Run on the Linux ABI target."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(__file__).resolve()
FIXTURE = ROOT / "fixtures/migration/cj1-uint-token-v1.json"
WORKER = ROOT / "evidence/bootstrap/w8.2/worker"
FAULT_SOURCE = Path(__file__).with_name("native_cj1_io.c")
GOOD = bytes.fromhex("413852530101000001000000")
ERROR = "IntegerRange"
sys.path.insert(0, str(ROOT))


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def require(ok, details):
    if not ok:
        raise ValueError(details)


def numeric_oracle(text):
    """Validate the elementary lexical conditions, then compare an exact decimal."""
    if not (text.isascii() and text.isdecimal() and len(text) <= 10):
        return ERROR
    if len(text) > 1 and text.startswith("0"):
        return ERROR
    number = Decimal(text)
    return int(number) if number <= 2**32 - 1 else ERROR


def python_result(text):
    import cj1
    try:
        return cj1.integer(text)
    except ValueError as err:
        if str(err) == ERROR:
            return ERROR
        raise


def observed(attempt, status, reason=None):
    require(attempt["status"] == status, (status, attempt))
    if reason is not None:
        require(attempt["reason"] == reason, (reason, attempt))
    require(attempt["responseHash"] == digest(bytes.fromhex(attempt["responseHex"])), attempt)


def vectors():
    import migration_contract as wire
    from native.cj1 import host
    fixtures = json.loads(FIXTURE.read_bytes())
    cases = dict(fixtures["cases"])
    cases.update((s, numeric_oracle(s)) for s in
                 ("1", "99", "100", "999", "1000", "16909060", "4294967289",
                  "4294967299", "4294967300", "9" * 64, "9A", "9\x7f"))
    cases.update((v["token"], numeric_oracle(v["token"])) for v in fixtures["wire"])
    golden = {v["token"]: v for v in fixtures["wire"]}
    rows = []
    for token, expected in cases.items():
        require(python_result(token) == expected == numeric_oracle(token), ("oracle", token))
        raw = wire.request(token)
        wanted = wire.response(expected).hex()
        if token in golden:
            require((raw.hex(), wanted) == (golden[token]["request"], golden[token]["response"]),
                    ("golden", token))
        attempt = host.invoke(token)
        observed(attempt, ERROR if expected == ERROR else "Ok")
        require(attempt["value"] == (None if expected == ERROR else expected), (token, attempt))
        require(attempt["requestHash"] == digest(raw) and attempt["responseHex"] == wanted
                and attempt["exitCode"] == 0 and not attempt["stderrHex"], (token, attempt))
        rows.append({"token": token, "expected": expected, "attempt": attempt})
    # These are genuine wire bytes in the used prefix. The text codec would use n=11.
    for payload in (b"\xff", b"9\x80", b"\x00"):
        raw = b"A8RQ\x01\x01" + bytes((len(payload), 0)) + payload.ljust(10, b"\0")
        attempt = host.invoke_frame(raw)
        observed(attempt, ERROR)
        require(attempt["responseHex"] == wire.response(ERROR).hex(), attempt)
        rows.append({"request": raw.hex(), "expected": ERROR, "attempt": attempt})
    return rows


def changed(raw, index, byte):
    return raw[:index] + bytes([byte]) + raw[index + 1:]


def malformed_requests():
    import migration_contract as wire
    from native.cj1 import host
    req = wire.request("0")
    cases = [
        ("eof-at-start", b"", "TruncatedInput"),
        ("short-prefix", req[:6], "TruncatedInput"),
        ("missing-byte", req[:-1], "TruncatedInput"),
        ("extra-byte", req + b"x", "InvalidFrame"),
        ("second-request", req + req, "InvalidFrame"),
        ("magic", changed(req, 0, 0), "InvalidFrame"),
        ("version", changed(req, 4, 2), "UnsupportedProtocol"),
        ("operation", changed(req, 5, 0), "InvalidFrame"),
        ("length", changed(req, 6, 12), "InvalidFrame"),
        ("reserved", changed(req, 7, 1), "InvalidFrame"),
        ("padding", changed(req, 17, 1), "InvalidFrame"),
        ("sentinel-padding", changed(req, 6, 11), "InvalidFrame"),
    ]
    rows = []
    for label, data, reason in cases:
        attempt = host.invoke_frame(data)
        observed(attempt, "ProtocolError", reason)
        require(attempt["exitCode"] == 64 and not attempt["responseHex"], (label, attempt))
        rows.append({"case": label, "request": data.hex(), "attempt": attempt})
    return rows


def peer(mode, path):
    """A controlled faulty peer, used only through the internal transport test seam."""
    if mode == "close-stdin":
        os.close(0)
        return 70
    sys.stdin.buffer.read()
    if mode == "hold-pipes":
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
        Path(path).write_text(json.dumps([os.getpid(), child.pid]))
        return 0
    if mode == "signal":
        os.kill(os.getpid(), signal.SIGTERM)
    if mode == "cpu-limit":
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (1, 2))
        while True:
            pass
    if mode == "stderr-overflow":
        os.write(2, b"x" * 4097)
        return 70
    if mode == "stderr-on-success":
        os.write(2, b"x")
    if mode == "internal":
        os.write(2, b"adapter fault\n")
        return 70
    if mode == "split-response":
        for byte in GOOD:
            os.write(1, bytes((byte,)))
            time.sleep(.001)
        return 0
    replies = {
        "short": GOOD[:-1], "extra": GOOD + b"x", "bad-magic": changed(GOOD, 0, 0),
        "version": changed(GOOD, 4, 2), "operation": changed(GOOD, 5, 2),
        "tag": changed(GOOD, 6, 2), "reserved": changed(GOOD, 7, 1),
        "error-with-value": changed(GOOD, 6, 1), "stderr-on-success": GOOD,
        "success-with-exit64": GOOD, "success-with-exit70": GOOD,
    }
    os.write(1, replies[mode])
    return {"success-with-exit64": 64, "success-with-exit70": 70}.get(mode, 0)


def faults(work):
    import migration_contract as wire
    from native.cj1 import host
    frame = wire.request("1")
    modes = [
        ("split-response", "Ok", None), ("short", "ProtocolError", "TruncatedOutput"),
        ("extra", "ProtocolError", "InvalidFrame"), ("bad-magic", "ProtocolError", "InvalidFrame"),
        ("version", "ProtocolError", "UnsupportedProtocol"),
        ("operation", "ProtocolError", "InvalidFrame"),
        ("tag", "ProtocolError", "InvalidFrame"), ("reserved", "ProtocolError", "InvalidFrame"),
        ("error-with-value", "ProtocolError", "InvalidFrame"),
        ("internal", "Unknown", "WorkerFailure"), ("signal", "Unknown", "WorkerFailure"),
        ("cpu-limit", "Unknown", "ResourceLimitExceeded"),
        ("stderr-overflow", "Unknown", "ResourceLimitExceeded"),
    ]
    def run(mode, payload=frame):
        return host._exchange([sys.executable, "-B", str(SCRIPT), "--peer", mode], payload)
    rows = []
    for mode, status, reason in modes:
        attempt = run(mode)
        observed(attempt, status, reason)
        if mode == "split-response":
            require(attempt["responseHex"] == GOOD.hex() and attempt["value"] == 1, attempt)
        if mode == "stderr-overflow":
            require(len(bytes.fromhex(attempt["stderrHex"])) <= 4096, attempt)
        if mode == "signal":
            require(attempt["signal"] == signal.SIGTERM, attempt)
        rows.append({"case": mode, "attempt": attempt})
    for mode in ["stderr-on-success", "success-with-exit64", "success-with-exit70"]:
        attempt = run(mode)
        require(attempt["status"] in ("ProtocolError", "Unknown") and attempt["value"] is None,
                (mode, attempt))
        rows.append({"case": mode, "attempt": attempt})
    # Exceed pipe capacity in this test seam, so a pending host write actually sees EPIPE.
    broken = run("close-stdin", frame * 65536)
    observed(broken, "Unknown", "TransportFailure")
    rows.append({"case": "closed-stdin-during-write", "attempt": broken})
    missing = host._exchange([str(work / "absent")], frame)
    observed(missing, "Unknown", "TransportFailure")
    rows.append({"case": "missing-image", "attempt": missing})
    pids = work / "pids"
    stalled = host._exchange([sys.executable, "-B", str(SCRIPT), "--peer", "hold-pipes", str(pids)],
                             frame)
    observed(stalled, "Unknown", "Timeout")
    require(4_900_000_000 <= stalled["elapsedNs"] < 8_000_000_000, stalled)
    parent, descendant = json.loads(pids.read_bytes())
    require(not Path(f"/proc/{parent}").exists(), ("leader not reaped", parent))
    stop = time.monotonic() + 1
    stat = Path(f"/proc/{descendant}/stat")
    while stat.exists():
        try:
            state = stat.read_text().rsplit(")", 1)[1].split()[0]
        except FileNotFoundError:
            break
        if state == "Z":
            break  # Reaping an orphan belongs to PID 1.
        if time.monotonic() >= stop:
            os.kill(descendant, signal.SIGKILL)
            raise RuntimeError("executor leaked live descendant")
        time.sleep(.01)
    rows.append({"case": "descendant-holds-stdout-after-leader-exit", "leaderReaped": True,
                 "descendantStopped": True, "attempt": stalled})
    return rows


@contextmanager
def raw_worker(path, **options):
    pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
    child = subprocess.Popen([path], **(pipes | options))
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        for pipe in (child.stdin, child.stdout, child.stderr):
            if pipe is not None:
                pipe.close()


def real_transport(work):
    import migration_contract as wire
    from native.cj1 import host
    from unittest.mock import patch
    frame = wire.request("16909060")
    with raw_worker(WORKER, bufsize=0) as proc:
        for segment in [frame[:2], frame[2:7], frame[7:10], frame[10:]]:
            proc.stdin.write(segment)
            time.sleep(.005)
        from select import select
        require(not select([proc.stdout], [], [], .02)[0], "worker did not wait for EOF")
        out, err = proc.communicate(timeout=5)
        require((proc.returncode, out, err) == (0, wire.response(16909060), b""), (out, err))
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        closed = subprocess.run([WORKER], input=frame, stdout=write_fd,
                                stderr=subprocess.PIPE, timeout=5)
    finally:
        os.close(write_fd)
    require(closed.returncode in (70, -signal.SIGPIPE), closed)
    original_write = os.write
    sizes = []
    def short_write(fd, data):
        sent = original_write(fd, data[:2])
        sizes.append(sent)
        return sent
    with patch.object(host.os, "write", short_write):
        partial = host.invoke_frame(frame)
    observed(partial, "Ok")
    require(partial["responseHex"] == out.hex() and sum(sizes) == len(frame)
            and len(sizes) > 1, (partial, sizes))
    io_probe = work / "io-probe"
    native = ROOT / "native/cj1"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-DAURA_PARSE=probe_parse",
                    "-I", str(native), str(native / "worker.c"), str(FAULT_SOURCE), "-o",
                    str(io_probe)], check=True, timeout=30)
    probe = subprocess.run([io_probe], capture_output=True, check=True, timeout=5)
    bwrap = shutil.which("bwrap")
    bare = {"status": "Unknown", "reason": "bwrap unavailable"}
    if bwrap:
        args = [bwrap, "--ro-bind", str(WORKER), "/worker", "--chdir", "/", "--clearenv", "/worker"]
        result = subprocess.run(args, input=frame, capture_output=True, timeout=5)
        restricted = result.stderr.startswith(b"bwrap:") and result.returncode != 0
        bare = {"status": "Unknown" if restricted else "Accepted", "argv": args,
                "exitCode": result.returncode, "stdoutHex": result.stdout.hex(),
                "stderr": result.stderr.decode(errors="replace")}
        if not restricted:
            require((result.stdout, result.stderr, result.returncode) == (out, b"", 0), bare)
    return {"fragmentedRequest": frame.hex(), "response": out.hex(), "EOFRequired": True,
            "emptyRootRun": bare,
            "shortClientWriteSizes": sizes, "shortClientWriteAttempt": partial,
            "closedStdoutExit": closed.returncode, "injectedTransportProbe": probe.stdout.decode().strip(),
            "probeSourceHash": digest(FAULT_SOURCE.read_bytes())}


def seed_observation():
    from native.cj1 import host
    result = []
    for token in ["0", "16909060", "4294967295", "4294967296", "1x"]:
        attempt = host.invoke(token)
        require(attempt["status"] in ("Ok", ERROR), attempt)
        result.append({key: attempt[key] for key in
                       ("status", "reason", "value", "responseHex", "stderrHex", "exitCode", "signal")})
    return result


def repeatability(work):
    samples = []
    for seed in ("0", "7", "184467"):  # PYTHONHASHSEED is consumed at interpreter startup.
        cwd = work / ("cwd-" + seed)
        cwd.mkdir()
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "--seed-observation"],
                                cwd=cwd, env={**os.environ, "PYTHONHASHSEED": seed},
                                capture_output=True, timeout=30, check=True)
        samples.append({"seed": seed, "cwd": cwd.name, "observations": json.loads(result.stdout)})
    require(all(s["observations"] == samples[0]["observations"] for s in samples), samples)
    return samples


def identity_negatives(work):
    from native.cj1 import host
    from unittest.mock import patch
    root = work / "identity"
    sources = [Path("manifests/migration.json"), Path(host.RECEIPT), Path(host.WORKER)]
    for source in sources:
        target = root / source
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes((ROOT / source).read_bytes())
    rows = []
    with patch.object(host, "ROOT", root), patch.object(host, "_exchange") as launch:
        for source in sources[1:]:
            target = root / source
            original = target.read_bytes()
            target.write_bytes(original + b"\x00")
            attempt = host.invoke("1")
            observed(attempt, "Unknown", "IdentityMismatch")
            launch.assert_not_called()
            rows.append({"modified": source.as_posix(), "attempt": attempt, "spawned": False})
            target.write_bytes(original)
    return rows


def summary(samples):
    ordered = sorted(samples)
    return {"count": len(samples), "medianNs": statistics.median(ordered),
            "p95Ns": ordered[math.ceil(.95 * len(ordered)) - 1]}


def cold_launch(work):
    """Cold-process samples on fresh private files, without altering host-global caches."""
    import migration_contract as wire
    original = WORKER.read_bytes()
    frame, expected = wire.request("16909060"), wire.response(16909060)
    launches, totals = [], []
    for index in range(15):
        image = work / f"cold-{index}"
        with image.open("x+b") as file:
            file.write(original)
            file.flush()
            os.fchmod(file.fileno(), 0o500)
            os.fsync(file.fileno())
            file.seek(0)
            require(digest(file.read()) == digest(original), "cold-copy hash")
            os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        start = time.perf_counter_ns()
        with raw_worker(image) as child:
            ready = time.perf_counter_ns()
            out, err = child.communicate(frame, timeout=5)
        stop = time.perf_counter_ns()
        require((out, err, child.returncode) == (expected, b"", 0), "cold execution")
        launches.append(ready - start)
        totals.append(stop - start)
    return {"method": "fresh file per process in Linux temporary directory, fsync, hash, "
                      "POSIX_FADV_DONTNEED (advisory); page-cache eviction not guaranteed",
            "filesystem": subprocess.check_output(["stat", "-f", "-c", "%T", str(work)], text=True).strip(),
            "imageHash": digest(original), "token": "16909060", "launch": summary(launches),
            "roundTrip": summary(totals), "launchNs": launches, "roundTripNs": totals}


def memory_sample():
    """Sample this image after its parser has returned, blocked on the final 12-byte write."""
    import migration_contract as wire
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        filled = 0
        while True:
            try:
                filled += os.write(write_fd, b"x" * 4096)
            except BlockingIOError:
                break
        os.set_blocking(write_fd, True)
        with raw_worker(WORKER, stdout=write_fd) as child:
            child.stdin.write(wire.request("4294967295"))
            child.stdin.close()
            proc = Path(f"/proc/{child.pid}")
            stop = time.monotonic() + 5
            while time.monotonic() < stop:
                # Linux x86-64 write(1, response, 12). The full pipe prevents its completion.
                call = (proc / "syscall").read_text().split()
                if call[0] == "1" and int(call[1], 0) == 1 and int(call[3], 0) == 12:
                    break
                time.sleep(.001)
            else:
                raise RuntimeError("worker did not reach its response syscall")
            status = (proc / "status").read_text()
            high = next(int(line.split()[1]) for line in status.splitlines() if line.startswith("VmHWM:"))
            maps = (proc / "smaps_rollup").read_text()
            resident = next(int(line.split()[1]) for line in maps.splitlines() if line.startswith("Rss:"))
            remaining = filled
            while remaining:
                chunk = os.read(read_fd, remaining)
                require(chunk and chunk == b"x" * len(chunk), "unexpected prefix in RSS pipe")
                remaining -= len(chunk)
            stop = time.monotonic() + 5
            while time.monotonic() < stop:
                pid, result, usage = os.wait4(child.pid, os.WNOHANG)
                if pid:
                    break
                time.sleep(.001)
            else:
                raise RuntimeError("RSS worker timeout")
            child.returncode = os.waitstatus_to_exitcode(result)
            os.set_blocking(read_fd, False)
            require(child.returncode == 0 and os.read(read_fd, 13) == wire.response(4294967295)
                    and not child.stderr.read(), "RSS worker result")
            return {"atResponseHighWaterKiB": high, "atResponseResidentKiB": resident,
                    "wait4MaxRssKiB": usage.ru_maxrss}
    finally:
        os.close(read_fd)
        os.close(write_fd)


def benchmark(tokens):
    from select import select
    from native.cj1 import host
    import cj1
    import migration_contract as wire
    callback = cj1.integer
    samples = {key: [] for key in ("spawnReturn", "pipeWrite", "readyPipeRead", "afterSendToExit",
                                    "rawProcessTotal", "verifiedHostTotal", "pythonCallback")}
    for token in tokens:
        frame = wire.request(token)
        want = wire.response(numeric_oracle(token))
        start = time.perf_counter_ns()
        with raw_worker(WORKER, bufsize=0) as proc:
            spawned = time.perf_counter_ns()
            require(proc.stdin.write(frame) == 18, "short benchmark write")
            sent = time.perf_counter_ns()
            proc.stdin.close()
            proc.stdin = None
            require(select([proc.stdout], [], [], 5)[0], "benchmark missing response")
            before_read = time.perf_counter_ns()
            prefix = os.read(proc.stdout.fileno(), 13)
            after_read = time.perf_counter_ns()
            remaining, err = proc.communicate(timeout=5)
            out = prefix + remaining
        done = time.perf_counter_ns()
        require((proc.returncode, out, err) == (0, want, b""), token)
        for key, elapsed in (("spawnReturn", spawned - start), ("pipeWrite", sent - spawned),
                             ("readyPipeRead", after_read - before_read),
                             ("afterSendToExit", done - sent), ("rawProcessTotal", done - start)):
            samples[key].append(elapsed)
        start = time.perf_counter_ns()
        attempt = host.invoke(token)
        samples["verifiedHostTotal"].append(time.perf_counter_ns() - start)
        require(attempt["status"] in ("Ok", ERROR) and attempt["responseHex"] == want.hex(), attempt)
        start = time.perf_counter_ns()
        for _ in range(1000):
            try:
                callback(token)
            except ValueError:
                pass  # Result and exact exception were verified separately for this token.
        samples["pythonCallback"].append((time.perf_counter_ns() - start) // 1000)
    document = ROOT / "w5/examples/F-modules.cj1"
    raw = document.read_bytes()
    decode = []
    for _ in range(21):
        start = time.perf_counter_ns()
        cj1.decode(raw)
        decode.append(time.perf_counter_ns() - start)
    rss = [memory_sample() for _ in range(9)]
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="aura-cj1-cold-") as local:
        cold = cold_launch(Path(local))
    return {
        "environment": {"system": platform.freedesktop_os_release()["PRETTY_NAME"],
                        "kernel": platform.release(), "machine": platform.machine(),
                        "cpu": next(line.split(":", 1)[1].strip() for line in
                                    Path("/proc/cpuinfo").read_text().splitlines()
                                    if line.startswith("model name")),
                        "python": platform.python_version(), "timer": "perf_counter_ns"},
        "oneRequestPerProcess": True, "requestBytes": 18, "responseBytes": 12,
        "tokensInOrder": tokens, "imageBytes": WORKER.stat().st_size,
        "firstMeasuredSpawnNs": samples["spawnReturn"][0],
        "firstRawRoundTripNs": samples["rawProcessTotal"][0],
        "cacheCondition": "ordinary repeated execution in WSL mounted Windows checkout; caches not evicted",
        "coldProcess": cold,
        "pythonCallbackIterationsPerSample": 1000, "summary": {k: summary(s) for k, s in samples.items()},
        "samplesNs": samples, "residentMemory": rss,
        "bootstrapCJ1": {"file": str(document.relative_to(ROOT)), "sha256": digest(raw),
                         "bytes": len(raw), **summary(decode)},
        "phaseBoundaries": "spawnReturn includes Popen setup and exec handoff; pipeWrite times parent send; "
                           "readyPipeRead times read syscall after readable notification; "
                           "afterSendToExit includes EOF, scheduling, parse, reply, close and reap",
    }


def run():
    from native.cj1 import host
    artifact_hash = digest(WORKER.read_bytes())
    receipt = json.loads((ROOT / host.RECEIPT).read_bytes())
    require(receipt["ELFHash"] == artifact_hash, "worker differs from build receipt")
    with tempfile.TemporaryDirectory(prefix="aura-cj1-test-") as directory:
        work = Path(directory)
        rows = vectors()
        results = {
            "scope": "W8.2 finite executable and transport observations",
            "suiteHash": digest(SCRIPT.read_bytes()), "fixtureHash": digest(FIXTURE.read_bytes()),
            "hostHash": digest(Path(host.__file__).read_bytes()), "workerHash": artifact_hash,
            "buildValidationID": receipt["ValidationID"], "objectHash": receipt["ObjectHash"],
            "numeric": rows,
            "malformedRequests": malformed_requests(), "realTransport": real_transport(work),
            "faultyPeer": faults(work), "repeatability": repeatability(work),
            "identity": identity_negatives(work),
            "performance": benchmark([row["token"] for row in rows if "token" in row]),
        }
    for row in results["numeric"] + results["malformedRequests"]:
        for key in ("ELFHash", "ObjectHash", "ValidationID"):
            require(row["attempt"][key] == receipt[key], ("mixed worker revisions", key, row))
    require(digest(WORKER.read_bytes()) == artifact_hash, "changed worker during suite")
    return {**results, "status": "Accepted"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", nargs="+")
    parser.add_argument("--seed-observation", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.peer:
        sys.exit(peer(args.peer[0], args.peer[1] if len(args.peer) > 1 else None))
    if args.seed_observation:
        print(json.dumps(seed_observation()))
    else:
        results = run()
        output = json.dumps(results, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf8")
        print("W8.2 native and transport checks Accepted" if args.output else output)
