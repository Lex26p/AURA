"""W8.4 Linux timing campaign. Run against the production frontend and configured decoder."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter_ns as clock
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import cj1
import native_cj1 as w82
from differential_cj1_platform import percentiles
from differential_cj1_protocol import baseline_tokens, decoder_result
from native.cj1 import host, qualified
from w1 import wire

MODES = ("bootstrap", "native", "compare")
DOCS = ("single", "full-F-modules", "many", "no-numbers", "early-error", "late-error")
SAMPLES = 101
PHASE_SAMPLES = 7
INVOCATIONS = 5


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def document(name):
    values = [str((2654435761 * i) & 0xffffffff).encode("ascii") for i in range(128)]
    if name == "single":
        return b"4294967295"
    if name == "full-F-modules":
        return (ROOT / "w5/examples/F-modules.cj1").read_bytes()
    if name == "no-numbers":
        return b'{"description":"' + b"x" * 32768 + b'"}'
    if name == "early-error":
        values[0] = b"4294967296"
    elif name == "late-error":
        values[-1] = b"4294967296"
    else:
        check(name == "many", name)
    return b"[" + b",".join(values) + b"]"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Phases:
    """Observe actual pipe syscalls and spawn in a separate, instrumented pass."""

    def __init__(self):
        self.spawn_ns = self.io_ns = self.lifecycle_ns = self.count = 0
        self.written = self.received = 0
        self.worker_fds = set()

    def install(self, stack):
        popen, write, read, exchange = subprocess.Popen, os.write, os.read, host._exchange

        def start(*args, **kwargs):
            begin = clock()
            proc = popen(*args, **kwargs)
            self.spawn_ns += clock() - begin
            self.count += 1
            self.worker_fds = {s.fileno() for s in (proc.stdin, proc.stdout, proc.stderr)}
            return proc

        def observe_read(fd, size):
            if fd not in self.worker_fds:
                return read(fd, size)
            begin = clock()
            try:
                data = read(fd, size)
                self.received += len(data)
                return data
            finally:
                self.io_ns += clock() - begin

        def observe_write(fd, data):
            if fd not in self.worker_fds:
                return write(fd, data)
            begin = clock()
            try:
                count = write(fd, data)
                self.written += count
                return count
            finally:
                self.io_ns += clock() - begin

        def observe_exchange(*args, **kwargs):
            begin = clock()
            try:
                return exchange(*args, **kwargs)
            finally:
                self.lifecycle_ns += clock() - begin
                self.worker_fds.clear()

        for obj, name, fn in ((subprocess, "Popen", start), (os, "write", observe_write),
                              (os, "read", observe_read), (host, "_exchange", observe_exchange)):
            stack.enter_context(patch.object(obj, name, fn))

    def totals(self):
        return self.spawn_ns, self.io_ns, self.lifecycle_ns - self.spawn_ns


def measure(mode, name, journal):
    from native.cj1.decoder import configured_decoder

    raw = document(name)
    expected, tokens = baseline_tokens(raw)
    check(expected["status"] == ("Rejected" if name.endswith("-error") else "Accepted"), name)
    n = len(tokens) if mode != "bootstrap" else 0
    check(name != "early-error" or len(tokens) == 1, "early rejection position")
    check(name not in ("late-error", "many") or len(tokens) == 128, "late position")
    check((name == "no-numbers") == (len(tokens) == 0), "numeric count")
    log = journal if mode == "compare" else None
    original = []
    if mode == "bootstrap":
        for _ in range(SAMPLES):
            begin = clock()
            result = decoder_result(wire.decode, raw)
            original.append(clock() - begin)
            check(result == expected, "unwrapped Python observation")
    setup = clock()
    with configured_decoder(mode, log_path=log) as route:
        setup = clock() - setup

        def once():
            start = clock()
            result = decoder_result(wire.decode, raw)
            delta = clock() - start
            check(result == expected, f"{mode}/{name} observation")
            return delta

        first_ns = once()
        timed = [once() for _ in range(SAMPLES)]
        main_report = route.summary()
        host_peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        check(main_report["nativeProcesses"] == n * (SAMPLES + 1), "timed process count")
        observer = Phases()
        phase_rows = []
        with ExitStack() as scope:
            observer.install(scope)
            for _ in range(PHASE_SAMPLES):
                before = observer.totals()
                once()
                phase_rows.append([v - old for v, old in zip(observer.totals(), before)])
        check(observer.count == n * PHASE_SAMPLES, "instrumented process count")
        check(observer.written == 18 * observer.count and observer.received == 12 * observer.count,
              "worker traffic")
        report = route.summary()
        calls = SAMPLES + 1 + PHASE_SAMPLES
        check(report["nativeProcesses"] == n * calls, "all process count")
        check(report["tokens"] == len(tokens) * calls and not report["mismatches"], "route callbacks")
        if mode == "compare":
            check(report["matches"] == len(tokens) * calls, "exact response matches")
        if mode != "bootstrap":
            check(report["identityVerified"], "qualified identity")
        before_exit = clock()
    exit_ns = clock() - before_exit
    invocations = []
    for _ in range(INVOCATIONS):
        begin = clock()
        with configured_decoder(mode, log_path=log) as fresh:
            result = decoder_result(wire.decode, raw)
        invocations.append(clock() - begin)
        check(result == expected and fresh.summary()["nativeProcesses"] == n, "fresh invocation")
    if log is not None:
        with log.open("rb") as stream:
            rows = sum(1 for _ in stream)
        check(rows == len(tokens) * (calls + INVOCATIONS), "journal rows")
    return {
        "status": expected["status"], "bytes": len(raw), "documentHash": sha(raw),
        "observationHash": sha(json.dumps(expected, sort_keys=True).encode("utf8")),
        "numericCallbacksPerDocument": len(tokens), "workerProcessesPerDocument": n,
        "measuredWorkerProcesses": SAMPLES * n, "firstDocumentNs": first_ns,
        "selectorEntryNs": setup, "selectorExitNs": exit_ns, "hostPeakKiB": host_peak,
        "freshInvocationWithEntryAndExit": percentiles(invocations),
        "totalWorkerProcessesForAllPasses": n * (calls + INVOCATIONS),
        "documentTiming": percentiles(timed), "documentSamplesNs": timed,
        **({"originalUnwrappedPython": percentiles(original)} if original else {}),
        "phasePass": {**{key: percentiles(column) for key, column in zip(
            ("popenWall", "pipeSyscallWall", "exchangeAfterPopen"), zip(*phase_rows))},
            "workerProcesses": observer.count, "requestBytes": observer.written,
            "responseBytes": observer.received},
        "routeCountersIncludingFirstAndPhasePass": report,
    }


def pure_controls(work):
    raw = (ROOT / qualified.BUILD).read_bytes()
    check(sha(raw) == qualified.BUILD_HASH, "qualified build receipt")
    receipt = json.loads(raw)
    src = ROOT / "native/cj1"
    for path, pin in ((src / "abi.h", receipt["SourceHashes"]["native/cj1/abi.h"]),
                      (ROOT / "evidence/bootstrap/w8.2/token.o", qualified.SUBJECT["ObjectHash"])):
        data = path.read_bytes()
        check(sha(data) == pin, path.name)
        (work / path.name).write_bytes(data)
    gcc = Path(shutil.which("gcc")).resolve()
    check(sha(gcc.read_bytes()) == receipt["HostTools"]["gcc"]["sha256"], "qualified GCC")
    probe = ROOT / "tests/integrated_cj1_costs.c"
    command = [str(gcc), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-I.",
               "-DAURA_PARSE=" + receipt["NativeSymbol"], str(probe), "token.o", "-o", "probe"]
    subprocess.run(command, check=True, cwd=work, timeout=30)
    results = {}
    for name in DOCS:
        _, tokens = baseline_tokens(document(name))
        if not tokens:
            results[name] = {"numericCallbacks": 0, "totalNumericProcessingNs": 0}
            continue
        frames = [host.encode_request(token) for token in tokens]
        run = subprocess.run([work / "probe"], cwd=work, check=True, timeout=30, capture_output=True,
                             input=b"".join(frame[6:7] + frame[8:] for frame in frames))
        native = json.loads(run.stdout)
        check(len(native["samplesNs"]) == SAMPLES, "ABI sample count")
        repeats = native["repetitions"]
        expected = sum(1 if int(t) > 0xffffffff else int(t) for t in tokens)
        check(native["checksum"] == expected * repeats * SAMPLES, "ABI checksum")
        python_samples = []
        for _ in range(SAMPLES):
            total = 0
            begin = clock()
            for _ in range(repeats):
                for token in tokens:
                    try:
                        total += cj1.integer(token)
                    except ValueError as exc:
                        if str(exc) != "IntegerRange":
                            raise
                        total += 1
            python_samples.append((clock() - begin) / repeats)
            check(total == expected * repeats, "Python checksum")
        results[name] = {"numericCallbacks": len(tokens), "documentRepetitionsPerSample": repeats,
                         "python": percentiles(python_samples), "qualifiedAURA": percentiles(native["samplesNs"])}
    return {"objectHash": receipt["ObjectHash"], "headerHash": sha((work / "abi.h").read_bytes()),
            "probeSourceHash": sha(probe.read_bytes()), "probeImageHash": sha((work / "probe").read_bytes()),
            "gccHash": receipt["HostTools"]["gcc"]["sha256"], "byDocument": results}


def benchmark():
    start = clock()
    utc_start = datetime.now(timezone.utc).isoformat()
    load = os.getloadavg()
    sources = ("native/cj1/decoder.py", "native/cj1/provider.py", "native/cj1/qualified.py",
               "native/cj1/host.py", "w1/wire.py", "tests/cj1.py", "tests/integrated_cj1_costs.c",
               "tests/integrated_cj1_performance.py")
    source_hashes = {name: sha((ROOT / name).read_bytes()) for name in sources}
    rows = {}
    with tempfile.TemporaryDirectory(prefix="aura-w84-bench-") as directory:
        work = Path(directory)
        for i, name in enumerate(DOCS):
            rows[name] = {}
            # Rotate mode order to spread startup/cache effects across the measurements.
            for mode in MODES[i % 3:] + MODES[:i % 3]:
                child = subprocess.run([sys.executable, "-B", __file__, "--child", mode, name,
                                        "--journal", str(work / "audit.jsonl")], check=True, timeout=600,
                                       stdout=subprocess.PIPE)
                res = json.loads(child.stdout)
                rows[name][mode] = res
                print(f"{name} {mode}: {res['documentTiming']['p50Ns'] / 1e6:.3f} ms", file=sys.stderr, flush=True)
                (work / "audit.jsonl").unlink(missing_ok=True)
            check(len({r["observationHash"] for r in rows[name].values()}) == 1, "observations differ")
        controls = pure_controls(work)
        with ExitStack() as stack:
            _, fd = qualified.open_worker(ROOT, stack)
            stack.enter_context(patch.object(w82, "WORKER", Path(f"/proc/self/fd/{fd}")))
            stack.enter_context(patch.object(w82, "raw_worker", partial(w82.raw_worker, pass_fds=(fd,))))
            worker_rss = [w82.memory_sample() for _ in range(5)]
    check(source_hashes == {name: sha((ROOT / name).read_bytes()) for name in sources},
          "measurement source changed during campaign")
    return {
        "format": "AURA.W8.4.IntegrationPerformance/1", "status": "Accepted",
        "platform": {"system": platform.system(), "kernel": platform.release(), "machine": platform.machine(),
                     "python": platform.python_version(), "logicalCPUsAvailable": len(os.sched_getaffinity(0)),
                     "cpu": next((v.split(":", 1)[1].strip() for v in Path("/proc/cpuinfo").read_text().splitlines()
                                  if v.startswith("model name")), None)},
        "utcStart": utc_start, "utcEnd": datetime.now(timezone.utc).isoformat(),
        "component": qualified.SUBJECT, "loadAverageStart": load, "loadAverageEnd": os.getloadavg(),
        "sourceHashes": source_hashes,
        "elapsedNs": clock() - start, "documents": rows, "matchedProcessingControls": controls,
        "workerMemoryAtResponse": worker_rss,
        "method": [
            "One fresh host per mode/document. Time actual w1.wire.decode with the configured production route. "
            "One first call, then 101 individual calls, then seven separately instrumented calls. "
            "Host and OS caches may be warm. Setup and exit (including compare log fsync) reported separately. "
            "Bootstrap also times 101 calls with the original unwrapped Python decoder before selecting the route.",
            "Five additional fresh invocations per document include selection, preflight, decoding and exit with "
            "compare journal flush. File caches may be warm. Their worker total is reported separately from "
            "the 101 calls and seven instrumented passes.",
            "Compare appends real JSONL on the local Linux temporary filesystem. Each returned observation, "
            "journal row count, process count, request/response byte count is checked. No concurrency or batching.",
            "All percentiles are ns per document: median, nearest-rank p95 and p99 if at least 100 observations. "
            "Phase pass sums actual Popen wall time, nonblocking pipe read/write syscall elapsed time and "
            "exchange wall after subtracting Popen. The last includes kernel scheduling, parsing, IPC and reap. "
            "The pipe column is part of that span; overlapping worker compute cannot be isolated by subtraction.",
            "Separate ABI and Python controls invoke the qualified object or original callback on the same token "
            "sequence as the real document, including range rejection. Batched means include loop/checksum cost. "
            "Processing uses Python in bootstrap, the qualified AURA function in native, and both in compare. "
            "These controls are direct processing measurements, not observations of a running worker's clock.",
            "Host peak is Linux RUSAGE_SELF ru_maxrss in KiB after untimed setup and timed pass, for each fresh host. "
            "Worker RSS is independently sampled after parsing U32_MAX, with the sealed qualified image blocked "
            "on its final write. VmHWM is the ELF high water; wait4 may also reflect the pre-exec host footprint. "
            "Only native and compare run this worker; peaks of different processes must not be added.",
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--child", nargs=2, metavar=("MODE", "DOCUMENT"), help=argparse.SUPPRESS)
    action.add_argument("--output", type=Path)
    parser.add_argument("--journal", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        print(json.dumps(measure(*args.child, args.journal)))
    else:
        result = benchmark()
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf8")
