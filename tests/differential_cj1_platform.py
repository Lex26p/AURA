"""W8.3 clean rebuilds and measured process/ABI costs on the qualified Linux target."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

import migration_contract as wire
import native_cj1 as prior
from cj1_validation_identity import ROOT, identify, sha
from native.cj1 import build

RELEASE = ROOT / "evidence/bootstrap/w8.2"
MAXIMUM = "4294967295"
SCRIPT = Path(__file__).resolve()


def read(path):
    return json.loads(path.read_bytes())


def check(actual, expected, label):
    if actual != expected:
        raise ValueError(f"{label}: {actual!r} != {expected!r}")


def release_receipt(identity):
    raw = (ROOT / "evidence/bootstrap/w8.2-component.json").read_bytes()
    check(sha(raw), identity["buildReceiptHash"], "component receipt")
    return json.loads(raw)


def fresh_build(folder):
    """Qualify the pristine RC1 compilation and pin bytes before the rebuilt worker is run."""
    identity = identify()
    receipt = release_receipt(identity)
    build.public("build", folder / "hosted")
    build.public("validate", folder / "hosted")
    manifest, hosted, symbol, unit = build.select_function(folder)
    for field, expected in (("root", identity["SnapshotRoot"]), ("revision", identity["SourceRevision"]),
                            ("buildID", identity["BuildID"]), ("artifactHash", receipt["HostedELFHash"])):
        check(manifest[field], expected, field)
    check(sha((folder / "hosted.manifest.json").read_bytes()), receipt["BuildManifestHash"], "RC1 manifest")
    check(sha((folder / "token.o").read_bytes()), identity["ObjectHash"], "rebuilt ABI probe input")
    check((symbol, unit), (receipt["NativeSymbol"], receipt["QualifiedUnit"]), "selected function")
    proof, _, _ = build.host_link(folder, symbol)
    check(proof["objects"], receipt["LinkInputs"], "link inputs")
    files = {}
    for name in ("worker", "token.o", "linux-io.o", "worker-host.o", "hosted", "worker.map", "link-proof.json"):
        files[name] = sha((folder / name).read_bytes())
        check(files[name], sha((RELEASE / name).read_bytes()), "published " + name)
    check(files["worker"], identity["ELFHash"], "new worker identity before execution")

    observations = []
    for token, result in (("0", 0), ("1x7", wire.ERROR), ("5000000000", wire.ERROR),
                          ("4294967296", wire.ERROR), (MAXIMUM, 2**32 - 1)):
        frame = wire.request(token)
        run = subprocess.run([folder / "worker"], input=frame, cwd=folder, capture_output=True, timeout=5)
        check((run.stdout, run.stderr, run.returncode), (wire.response(result), b"", 0), token)
        observations.append({"token": token, "request": frame.hex(), "stdout": run.stdout.hex(),
                             "stderr": run.stderr.hex(), "exitCode": run.returncode})
    return {
        "files": files, "buildID": manifest["buildID"], "sourceRevision": manifest["revision"],
        "SIR": manifest["sirHash"], "OIR": manifest["oirHash"], "MIR": manifest["mirHash"],
        "hostedW7ID": hosted["validationID"], "hostedW6ID": hosted["w6"]["validationID"],
        "hostedStages": hosted["stages"], "hostedExecution": hosted["observed"],
        "selectedUnit": unit, "qualifiedSymbol": symbol, "observations": observations,
    }


def rebuild():
    def one(seed):
        with tempfile.TemporaryDirectory(prefix=f"aura-w83-{seed}-") as directory:
            run = subprocess.run([sys.executable, "-B", str(SCRIPT), "--child-build", directory],
                                 cwd=directory, env={**os.environ, "PYTHONHASHSEED": str(seed)},
                                 stdout=subprocess.PIPE, timeout=600, check=True)
        return {"seed": seed, **json.loads(run.stdout)}

    with ThreadPoolExecutor(max_workers=2) as pool:
        builds = list(pool.map(one, (1303, 5307)))
    for field in ("files", "sourceRevision", "buildID", "SIR", "OIR", "MIR", "hostedExecution", "observations"):
        check(builds[0][field], builds[1][field], "two fresh builds: " + field)
    return {"builds": builds, "comparison": "fresh private Linux directories; byte-identical to release",
            "component": identify(), "status": "Accepted"}


def percentiles(samples):
    values = sorted(samples)
    result = {"count": len(values), "p50Ns": statistics.median(values),
              "p95Ns": values[math.ceil(.95 * len(values)) - 1]}
    if len(values) >= 100:
        result["p99Ns"] = values[math.ceil(.99 * len(values)) - 1]
    return result


def direct_abi(receipt):
    src = ROOT / "native/cj1"
    gcc = receipt["HostTools"]["gcc"]
    check(sha(Path(shutil.which("gcc")).read_bytes()), gcc["sha256"], "host ABI compiler")
    command, = [args for args in receipt["HostCommands"] if args[0] == "gcc" and "abi-probe.c" in args]
    with tempfile.TemporaryDirectory(prefix="aura-w83-abi-") as directory:
        work = Path(directory)
        for name in ("abi.h", "abi-probe.c"):
            path = src / name
            raw = path.read_bytes()
            check(sha(raw), receipt["SourceHashes"][path.relative_to(ROOT).as_posix()], name)
            (work / name).write_bytes(raw)
        raw = (RELEASE / "token.o").read_bytes()
        check(sha(raw), receipt["ObjectHash"], "ABI probe input")
        (work / "token.o").write_bytes(raw)
        subprocess.run(command, cwd=work, check=True, timeout=30)
        image_hash = sha((work / "abi-probe").read_bytes())
        trials = []
        for _ in range(4):
            run = subprocess.run([work / "abi-probe"], capture_output=True, cwd=work, timeout=15, check=True)
            check(run.stderr, b"", "ABI stderr")
            trial = json.loads(run.stdout)
            check((trial["canaryVectors"], trial["bufferFills"], trial["totalCalls"], trial["checksum"]),
                  (5, 2, 310000, (2**32 - 1) * 310000), "ABI canaries and checksum")
            trials.append(trial)
    durations = [value for trial in trials for value in trial["samplesNsPerCall"]]
    return {"token": MAXIMUM, "objectHash": receipt["ObjectHash"], "testImageHash": image_hash,
            "inputCanariesAndOutputGuards": "5 vectors x 2 fills per process; both input and guard bytes checked",
            "callsPerSample": trials[0]["callsPerSample"], "processes": trials, **percentiles(durations)}


def benchmark():
    # W8.2 used these same ordered 40 strings. Run that campaign unchanged, then control
    # for input variation by timing 128 identical U32_MAX tokens across all public paths.
    identity = identify()
    receipt = release_receipt(identity)
    previous = read(RELEASE / "tests.json")["performance"]
    start = time.monotonic()
    load_start = os.getloadavg()
    mixed = prior.benchmark(previous["tokensInOrder"])
    max_runs = prior.benchmark([MAXIMUM] * 128)
    abi = direct_abi(receipt)
    check(identity, identify(), "selected image changed during measurements")
    for report in (mixed, max_runs):
        report["percentilesNs"] = {key: percentiles(values) for key, values in report["samplesNs"].items()}
    return {
        "status": "Accepted", "component": identity, "sameMachineAsW82": mixed["environment"] == previous["environment"],
        "measurementSeconds": time.monotonic() - start, "loadAverageStart": load_start,
        "loadAverageEnd": os.getloadavg(), "mixedW82Inputs": mixed, "maximum": max_runs,
        "directABI": abi, "historical": {"performanceSource": "evidence/bootstrap/w8.2/tests.json",
            "mixedSummary": previous["summary"], "abiSummary": percentiles(read(RELEASE / "abi.json")["samplesNsPerCall"])},
        "sampling": "monotonic wall clock; p50 median, p95/p99 nearest rank; p99 requires >=100 samples; "
                    "ABI and Python values are loop batch means; process values are individual invocations. "
                    "New processes, interleaved raw and verified host calls. Kernel cache eviction is advisory. "
                    "W8.2 memory samples stop after parsing at the blocked write; wait4 includes pre-exec RSS.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--child-build", type=Path, help=argparse.SUPPRESS)
    modes.add_argument("--rebuild", action="store_true")
    modes.add_argument("--benchmark", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.child_build:
        print(json.dumps(fresh_build(args.child_build.resolve())))
    else:
        if args.output is None:
            parser.error("--output is required")
        result = rebuild() if args.rebuild else benchmark()
        result["runnerHash"] = sha(SCRIPT.read_bytes())
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf8")
        print(args.output, result["status"])
