"""Linux W8.4 integration checks for callback scope and comparison journal lifetime."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys
import tempfile
from threading import Barrier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.cj1.decoder import cj1, configured_decoder
from native.cj1.provider import ProviderError


def check(condition, detail):
    if not condition:
        raise AssertionError(detail)


def rejected(action):
    try:
        action()
    except ProviderError as exc:
        check(exc.code == "InvalidConfiguration", str(exc))
        return exc.code
    raise AssertionError("expected InvalidConfiguration")


def run(work):
    log = work / "guards.jsonl"
    original = cj1.json
    check(original is json, "original JSON binding")
    with configured_decoder("compare", log_path=log) as outer:
        check(cj1.decode(b"[0]") == [0], "outer route")
        with configured_decoder("native") as inner:
            check(cj1.decode(b"4294967295") == 4294967295, "inner route")
            check(json.loads("32", parse_int=cj1.integer) == 32, "unrelated stdlib call")
        check(cj1.decode(b"1") == 1, "restored outer route")
    check(cj1.json is original, "JSON binding after nested scopes")
    check(outer.summary()["matches"] == 2 and inner.summary()["nativeProcesses"] == 1
          and inner.summary()["pythonCalls"] == 0, "independent nested counters")
    escaped = rejected(lambda: inner.integer("9"))
    try:
        with configured_decoder("bootstrap"):
            raise ValueError("caller failed")
    except ValueError as exc:
        check(exc.args == ("caller failed",), "caller's diagnostic")
    check(cj1.json is original, "exception cleanup")

    barrier = Barrier(3, timeout=10)

    def parallel(mode):
        with configured_decoder(mode, log_path=log if mode == "compare" else None) as route:
            barrier.wait()
            check(cj1.decode(b"[2,3]") == [2, 3], mode)
            barrier.wait()
        return route.summary()

    modes = ["compare", "compare", "bootstrap"]
    with ThreadPoolExecutor(len(modes)) as pool:
        summary = list(pool.map(parallel, modes))
    counts = [s["nativeProcesses"] for s in summary]
    check(counts == [2, 2, 0], "separate thread selections")
    check(cj1.json is original, "thread cleanup")
    rows = list(map(json.loads, log.read_bytes().splitlines()))
    check(len(rows) == 6 and all(r["MatchStatus"] == "Match" for r in rows), "6 intact append records")
    check(sorted(r["PythonResult"] for r in rows) == [0, 1, 2, 2, 3, 3], "thread results")
    check(len({r["ComparisonID"] for r in rows}) == 4, "stable per-input observations across sessions")

    foreign = work / "source.cj1"
    before = b'{"value":13}\n'
    foreign.write_bytes(before)
    symlink = work / "symlink"
    symlink.symlink_to(log)
    fifo = work / "fifo"
    os.mkfifo(fifo)
    truncated = work / "truncated.jsonl"
    truncated.write_bytes(log.read_bytes()[:-1])

    def open_compare(destination):
        with configured_decoder("compare", log_path=destination):
            pass

    errors = {path.name: rejected(lambda: open_compare(path))
              for path in (foreign, symlink, fifo, truncated)}
    check(foreign.read_bytes() == before and log.read_bytes().count(b"\n") == 6,
          "rejected paths have no side effects")
    check(cj1.json is original, "failed selection cleanup")
    return {
        "format": "AURA.W8.4.ProviderGuards/1", "status": "Accepted",
        "nestedCompareMatches": 2, "nestedNativeProcesses": 1,
        "unrelatedStdlibCallback": "original Python", "closedCallback": escaped,
        "exceptionRestoredJSONBinding": True, "concurrentModes": modes,
        "concurrentNativeProcesses": counts, "journalRows": len(rows),
        "distinctComparisonIDs": len({r["ComparisonID"] for r in rows}),
        "rejectedJournalPaths": errors, "foreignInputPreserved": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura-w84-guards-") as tmp:
        result = json.dumps(run(Path(tmp)), sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(result.encode("utf-8"))
    print(result, end="")
