"""Run one native Release benchmark process per dataset and collect raw measurements."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import time


def main():
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("binary", type=Path)
    arguments.add_argument("--output", type=Path, required=True)
    arguments.add_argument("--engine",type=Path,help="optional native CLI next to benchmark by default")
    args = arguments.parse_args()
    binary = args.binary.resolve(strict=True)
    engine=(args.engine or binary.with_name("aura"+binary.suffix)).resolve(strict=True)
    metrics = []
    with tempfile.TemporaryDirectory(prefix="aura24-benchmark-") as temporary:
        for n in (1000, 10000, 100000):
            directory = Path(temporary) / str(n)
            result = subprocess.run([binary, directory, str(n)], capture_output=True, text=True, timeout=1800)
            if result.returncode:
                raise RuntimeError(f"{n} rows failed ({result.returncode})\n{result.stderr}\n{result.stdout}")
            report = json.loads(result.stdout)
            assert report["records"] == n and report["sequence"] == 1 + (n + 3999) // 4000 + 7
            assert 0 < report["filterMatches"] < n and report["peakRssBytes"] > 0
            start=time.perf_counter_ns()
            cold=subprocess.run([engine,directory,"d-audit"],capture_output=True,text=True,timeout=1800,check=True)
            report["coldAuditUs"]=(time.perf_counter_ns()-start)//1000
            audited=json.loads(cold.stdout)
            assert audited["status"]=="consistent" and audited["sequence"]==report["sequence"] and audited["records"]==n
            report["coldStateHash"]=audited["stateHash"]
            print(json.dumps(report, sort_keys=True), flush=True)
            metrics.append(report)
    evidence = {"platform": platform.platform(), "architecture": platform.machine(), "batchSize": 4000,
                "benchmarkSha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "measurements": metrics}
    args.output.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
