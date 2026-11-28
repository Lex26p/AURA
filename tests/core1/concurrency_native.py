"""Build and exercise the tasks/1 Linux runtime independently of CJ1 lowering."""
import argparse
import hashlib
import json
import os
import platform
import shlex
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    "runtime/allocation.c", "runtime/allocation.h", "runtime/concurrency.c",
    "runtime/concurrency.h", "tests/core1/concurrency_runtime.c",
)
# Numbering follows R6 section 19. The C harness also asserts the ownership
# and lifecycle postconditions before a run can exit successfully.
NEGATIVE = {
    7: ("RegistrationFailed", 1, "group.open", "registration refused"),
    8: ("R5.Ok", 0, "spawn.refused", "sender reads original Buf"),
    9: ("Pending", 9, "cancel.request", "running task still owns capture"),
    12: ("Full", 4, "channel.send", "sender reads original Buf"),
    13: ("Closed", 5, "channel.close", "sender reads original Buf"),
    16: ("R5.StaleResource", 8, "cancel.ack", "double free refused, provider usage zero"),
    18: ("RuntimeViolation", 11, "task.running", "callback has no terminal action"),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command):
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=45, check=True)


def check_run(compiler, target, sanitize):
    options = ["-std=c11", "-O1" if sanitize else "-O2", "-Wall", "-Wextra", "-Werror",
               "-g", "-pthread", "-no-pie"]
    if sanitize:
        options += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    command = [compiler, *options, SOURCES[2], SOURCES[4], "-o", str(target)]
    run(command)
    output = run([str(target)]).stdout.splitlines()
    rows, checks = {}, []
    for line in output:
        if line.endswith(": OK"):
            checks.append(line[:-4])
            continue
        name, number, group_id, task_id, resource, observed = line.split()
        number = int(number)
        code, expected, last, observation = NEGATIVE[number]
        if name != "negative" or int(observed) != expected or number in rows:
            raise ValueError(f"unexpected native observation: {line}")
        rows[number] = {"code": code, "tag": int(observed), "stage": "runtime",
                        "lastAcceptedStage": last, "groupID": int(group_id) or None,
                        "taskID": int(task_id) or None, "resourceID": int(resource) or None,
                        "observation": observation, "status": "Accepted",
                        "publication": "hosted test ELF ran"}
    if set(rows) != set(NEGATIVE) or len(checks) != 6:
        raise ValueError("incomplete native contract run")
    return {"compiler": run([compiler, "--version"]).stdout.splitlines()[0],
            "command": shlex.join(command), "elfSha256": sha(target), "exitCode": 0,
            "checks": checks, "negative": dict(sorted(rows.items()))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sanitize", action="store_true", help="also run Clang ASan and UBSan")
    args = parser.parse_args()
    directory = ROOT / "build/core1/r6"
    directory.mkdir(parents=True, exist_ok=True)
    report = {"status": "Rejected", "platform": platform.system() + " " + platform.machine(),
              "sourceSha256": {path: sha(ROOT / path) for path in SOURCES}}
    try:
        if sys.platform != "linux" or platform.machine() != "x86_64":
            raise ValueError("requires Linux x86-64")
        report["native"] = check_run(os.environ.get("CC", "cc"), directory / "runtime-contracts.elf", False)
        if args.sanitize:
            report["sanitizers"] = check_run("clang", directory / "runtime-sanitizers.elf", True)
        report["status"] = "Accepted"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
        if isinstance(exc, subprocess.CalledProcessError):
            report["stderr"] = exc.stderr
            report["stdout"] = exc.stdout
    path = directory / "native.json"
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{report['status']}: {path.relative_to(ROOT)}")
    if report["status"] != "Accepted":
        print(report.get("stderr", report["error"]), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
