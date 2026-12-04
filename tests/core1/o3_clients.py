"""Run O3's linked U64 clients on Linux; build both products with ordinary aura first."""
import argparse
import collections
import hashlib
import json
import os
import platform
import shutil
import statistics
import struct
import subprocess
import tempfile
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
U64_MAX = (1 << 64) - 1
ENCODE = "aura_place_656e636f6465"
VARIANTS = ("base", "candidate")
ITERATIONS = 5_000_000


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def pack(words):
    return struct.pack(f"<{len(words)}Q", *words)


def probe_oracle(words):
    first, second, n = words
    return [first, second, n * second + n * (n + 1) // 2]


def cases():
    observed = json.loads((ROOT / "evidence/core1/r19-numeric.json").read_text())[
        "products"]["q1-u64"]["observed"]
    # Partition the hits by distinct return address; the OOM path has two callers.
    counts = {"empty": [], "group": [2], "permuted": [2], "refused-owner": [1, 1]}
    q1 = {name: (case["input"], case["expected"], counts[name], case["addressSpaceLimit"])
          for name, case in observed.items()}
    for name, value in (("zero", 0), ("max", U64_MAX)):
        q1[name] = ([1, U64_MAX, 35, value], [0, 1, 35, value], [1], None)
    probe = {}
    for name, words in (("ordinary", [27, 11, 0]), ("zero-max", [0, U64_MAX, 0]),
                        ("repeated", [U64_MAX, 0, 17])):
        n = words[-1]
        probe[name] = (words, probe_oracle(words), [1, 1] + ([n] if n else []), None)
    return {"q1": q1, "probe": probe}


def assert_output(path, expected):
    actual = path.read_bytes()
    if actual != pack(expected):
        raise ValueError(f"Output mismatch: expected {expected}, got {actual.hex()}")


def observe_calls(program, work, case):
    """Break at the original ELF symbol, count mapped callers, sample VmHWM at exit."""
    words, expected, counts, limit = case
    (work / "input.bin").write_bytes(pack(words))
    wrapper = f"set exec-wrapper /usr/bin/prlimit --as={limit} --" if limit else ""
    commands = work / "trace.gdb"
    commands.write_text(f"""set pagination off
set debuginfod enabled off
set disable-randomization off
{wrapper}
python
import collections, gdb, json
hits = collections.Counter()
hwm = None
class Entry(gdb.Breakpoint):
    def stop(self):
        caller = gdb.newest_frame().older()
        hits[f"{{caller.name()}}@{{caller.pc():#x}}"] += 1
        return False
entry = Entry("*{ENCODE}", internal=True)
end
catch syscall exit exit_group
commands
silent
python
with open("/proc/%s/status" % gdb.selected_inferior().pid) as status:
    hwm = int(next(line for line in status if line.startswith("VmHWM:")).split()[1])
end
continue
end
run < input.bin > output.bin
python
print("O3_OBS " + json.dumps([hits, hwm, int(gdb.parse_and_eval("$_exitcode"))]))
end
""")
    result = subprocess.run(["gdb", "-nx", "-q", "-batch", "-iex", "set auto-load off",
                             "-x", str(commands), str(program)], cwd=work,
                            capture_output=True, text=True, timeout=45)
    observations = [line.removeprefix("O3_OBS ") for line in result.stdout.splitlines()
                    if line.startswith("O3_OBS ")]
    if result.returncode or len(observations) != 1 or "Python Exception" in result.stderr:
        raise RuntimeError(result.stdout + result.stderr)
    hits, hwm_kib, exit_code = json.loads(observations[0])
    if sorted(hits.values()) != sorted(counts) or exit_code != 0 or not hwm_kib:
        raise ValueError(f"Unexpected hit counts, HWM or exit code: {observations[0]}\n{result.stderr}")
    assert_output(work / "output.bin", expected)
    return {"input": words, "output": expected, "exit": exit_code, "rlimitAsBytes": limit,
            "encodeCalls": sum(hits.values()), "callerReturnPC": hits, "vmHwmKiB": hwm_kib}


def timed_run(program, stdin, stdout, expected):
    stdin.seek(0)
    stdout.seek(0)
    stdout.truncate()
    actions = [(os.POSIX_SPAWN_DUP2, stdin.fileno(), 0),
               (os.POSIX_SPAWN_DUP2, stdout.fileno(), 1)]
    start = time.perf_counter_ns()
    pid = os.posix_spawn(program, [program], os.environ, file_actions=actions)
    _, status, usage = os.wait4(pid, 0)
    elapsed = time.perf_counter_ns() - start
    stdout.seek(0)
    if os.waitstatus_to_exitcode(status) or stdout.read() != expected:
        raise ValueError(f"Timed client {program} returned an incorrect result or failed")
    return {"wallNs": elapsed, "cpuUs": round((usage.ru_utime + usage.ru_stime) * 1e6)}


def time_client(paths, work, words, expected):
    stdin_path = work / "timed.in"
    stdin_path.write_bytes(pack(words))
    expected_bytes = pack(expected)
    calibration = []
    pairs = []
    with stdin_path.open("rb", buffering=0) as stdin, (work / "timed.out").open("w+b", buffering=0) as stdout:
        for version in VARIANTS:
            timed_run(paths[version], stdin, stdout, expected_bytes)
        for _ in range(4):
            calibration.append([timed_run(paths["base"], stdin, stdout, expected_bytes)
                                for _ in range(2)])
        for index in range(8):
            order = VARIANTS if index % 2 == 0 else VARIANTS[::-1]
            pairs.append({"order": order, "runs": {
                variant: timed_run(paths[variant], stdin, stdout, expected_bytes) for variant in order}})
    noise = [second["wallNs"] - first["wallNs"] for first, second in calibration]
    deltas = [p["runs"]["candidate"]["wallNs"] - p["runs"]["base"]["wallNs"] for p in pairs]
    return {"input": words, "expected": expected, "calibrationAA": calibration, "pairs": pairs,
            "minMaxAADifferenceNs": [min(noise), max(noise)],
            "medianDeltaCandidateMinusBaseNs": statistics.median(deltas),
            "minMaxDifferenceNs": [min(deltas), max(deltas)],
            "medianWallNs": {k: statistics.median(p["runs"][k]["wallNs"] for p in pairs)
                             for k in VARIANTS}}


def run(products):
    suite = cases()
    shared_module = ROOT / "examples/flow/group-u64-values.cj1"
    result = {"test": digest(Path(__file__)), "sourceModule": digest(shared_module),
              "environment": {"kernel": platform.release(), "architecture": platform.machine(),
                              "python": platform.python_version(),
                              "gdb": subprocess.check_output(["gdb", "--version"], text=True).splitlines()[0]},
              "method": {"calls": "GDB entry at linked encode; grouped by actual caller return PC.",
                         "rss": "Inferior /proc/PID/status VmHWM in KiB at exit syscall, in separate GDB run.",
                         "wall": "Pinned posix_spawn to wait4, includes process launch, U64 file I/O and exit. "
                                 "One warm-up per ELF, four A/A pairs, eight alternating AB/BA pairs. "
                                 "ELFs copied to Linux temporary filesystem. No cache flushing.",
                         "criterion": "Wall benefit requires all eight paired changes in the same direction, "
                                      "median improvement of at least 5% of baseline time, and a median "
                                      "delta outside the range of baseline A/A differences."},
              "products": {}, "timings": {}}
    with tempfile.TemporaryDirectory(prefix="aura-o3-clients-") as directory:
        work = Path(directory)
        paths = collections.defaultdict(dict)
        for variant in VARIANTS:
            result["products"][variant] = {}
            for client, client_cases in suite.items():
                source = products / variant / client / "program"
                manifest = json.loads(source.with_suffix(".manifest.json").read_text())
                if manifest["sourceFiles"][shared_module.name] != digest(shared_module):
                    raise ValueError(f"{source} did not use the original module")
                elf = work / f"{variant}-{client}"
                shutil.copyfile(source, elf)
                elf.chmod(0o700)
                if digest(elf) != digest(source) or digest(elf) != manifest["artifactHash"]:
                    raise ValueError(f"ELF {elf} differs from the bound product")
                paths[client][variant] = str(elf)
                result["products"][variant][client] = {
                    "elf": digest(elf), "buildID": manifest["buildID"],
                    "cases": {name: observe_calls(elf, work, case) for name, case in client_cases.items()}}
        original_affinity = os.sched_getaffinity(0)
        cpu = min(original_affinity)
        result["environment"]["timingCpu"] = cpu
        result["environment"]["loadavgBeforeTiming"] = os.getloadavg()
        os.sched_setaffinity(0, {cpu})
        try:
            result["timings"]["q1"] = time_client(paths["q1"], work, *suite["q1"]["group"][:2])
            words = [U64_MAX, 17, ITERATIONS]
            result["timings"]["probe"] = time_client(paths["probe"], work, words, probe_oracle(words))
            result["timings"]["probe"]["derivedCallsPerRun"] = 2 + ITERATIONS
        finally:
            os.sched_setaffinity(0, original_affinity)
        result["environment"]["loadavgAfterTiming"] = os.getloadavg()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--products", type=Path, default=ROOT / "build/core1/o3")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run(args.products.resolve())
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({name: data["medianWallNs"] for name, data in report["timings"].items()}))
