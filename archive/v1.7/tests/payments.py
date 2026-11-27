"""Exercise the native dispatcher against a separate durable payment process."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "demo/payment_service.py"


def require(test, reason):
    if not test:
        raise AssertionError(reason)


def call(argv, code=0, **options):
    proc = subprocess.run(argv, encoding="utf-8", capture_output=True, timeout=20, **options)
    require(proc.returncode == code, f"{argv[1:]}: exit {proc.returncode}, {proc.stdout} {proc.stderr}")
    return proc.stdout.strip() if code == 0 else (proc.stdout + proc.stderr).strip()


@contextlib.contextmanager
def provider(db, policy):
    process = subprocess.Popen([sys.executable, SERVICE, "serve", db, "--service", "test",
                                "--policy", policy, "--port", "0"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, encoding="utf-8")
    try:
        ready = queue.Queue()
        def read_ready():
            ready.put((process.stdout.readline().strip(), process.stdout.readline().strip()))
        threading.Thread(target=read_ready, daemon=True).start()
        port, service = ready.get(timeout=10)
        require(port.startswith("port=") and service.startswith("service=svc-"), "provider startup")
        yield int(port[5:]), service[8:]
    finally:
        if process.poll() is None:
            process.terminate()
        process.communicate(timeout=10)


def exercise(exe, work, policy, seed):
    db = work / "ledger.db"
    if seed:
        shutil.copyfile(seed, db)
    project = work / "project"
    env = {k: v for k, v in os.environ.items() if k not in ("AURA_EFFECT_CRASH", "AURA_CRASH")}
    def aura(*args, code=0, extra=None):
        return call([exe, project, *args], code, env={**env, **(extra or {})})
    def control(command, *args):
        return call([sys.executable, SERVICE, command, db, *args])
    def stats():
        return json.loads(control("stats"))
    def file(name, value):
        path = work / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path
    def ops():
        return json.loads(aura("ops", "day"))
    def operation(order):
        return next(op for op in ops() if op["request"]["order"] == order)
    def batch(order, unit=11, qty=2, **kwargs):
        event = {"event": "place", "input": {"order": order, "lines": [{"unit": unit, "qty": qty}]}}
        return aura("batch", "day", file("events.json", [event]), **kwargs)
    def place(order):
        require("status=ok" in batch(order), "order placement")
        op = operation(order)
        require(op["status"] == "prepared" and op["request"]["amount"] == 22, "typed intent")
        return op["id"]
    def send(op, cmd="dispatch", **kwargs):
        return json.loads(aura(cmd, "day", op, **kwargs))
    def state():
        return json.loads(aura("state", "day"))["orders"]

    with provider(db, policy) as (port, identity):
        aura("init", ROOT / "demo/orders.json")
        aura("bind", "storefront", identity, str(port), policy)
        aura("start", "day", "R1")
        if policy == "manual":
            uncertain = place("manual-lost")
            control("fault", "drop-after")
            require(send(uncertain)["status"] == "unknown", "loss must be uncertain")
            require("unsafe external retry" in aura("dispatch", "day", uncertain, code=1), "unsafe retry")
            require(send(uncertain, "reconcile")["status"] == "success", "authoritative receipt")
            missing = place("manual-absent")
            control("fault", "drop-before")
            require(send(missing)["status"] == "unknown", "missing reply")
            require(send(missing, "reconcile")["status"] == "unknown", "absent is not final")
            aura("dispatch", "day", missing, code=1)
            require(stats()["debits"] == 1 and stats()["charges"] == 2, "manual reissued a charge")
            print("PASS manual policy, read-only recovery and ambiguous absence")
        else:
            paid = place("paid")
            require(send(paid)["status"] == "success" and state()["paid"]["status"] == "paid", "payment")
            require(stats()["debits"] == 1, "one physical debit")
            print("PASS 01 success and order state")
            refused = place("refused")
            control("fault", "refuse")
            denied = send(refused)
            require(denied["status"] == "refused" and denied["receipt"] and
                    state()["refused"]["status"] == "declined" and stats()["debits"] == 1, "decline")
            print("PASS 02 definitive refusal")
            missing = place("drop-before")
            control("fault", "drop-before")
            require(send(missing)["status"] == "unknown" and stats()["debits"] == 1, "drop before debit")
            require(send(missing, "reconcile")["status"] == "unknown", "absent lookup")
            require(send(missing)["status"] == "success" and stats()["debits"] == 2, "safe retry")
            print("PASS 03 lost request before execution")
            lost = place("drop-after")
            control("fault", "drop-after")
            require(send(lost)["status"] == "unknown" and stats()["debits"] == 3 and
                    state()["drop-after"]["status"] == "unknown", "lost answer")
            print("PASS 04 committed debit and lost response")
            settled = send(lost)
            require(settled["status"] == "success" and settled["attempts"] == 2 and stats()["debits"] == 3,
                    "same key must not repeat the effect")
            before = stats()
            require(send(lost) == settled and stats() == before, "terminal local duplicate")
            print("PASS 05 same-key retry and terminal duplicate")
            err = aura("dispatch", "day", lost, file("wrong.json", {"order":"drop-after", "amount":23}), code=1)
            require("parameters differ" in err and stats() == before, "payload conflict reached provider")
            print("PASS 06 changed parameters rejected")
            batch("crash-prepared", code=82, extra={"AURA_CRASH":"after"})
            pending = operation("crash-prepared")
            require(pending["status"] == "prepared" and pending["attempts"] == 0 and stats() == before,
                    "durable intent before send")
            require(send(pending["id"])["status"] == "success" and stats()["debits"] == 4, "resume prepared")
            print("PASS 07 process exit after durable intent, before dispatch")
            interrupted = place("kill-before-reply")
            control("fault", "pause-after")
            process = subprocess.Popen([exe, project, "dispatch", "day", interrupted],
                                       env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                end = time.monotonic() + 8
                while not stats()["held"] and process.poll() is None and time.monotonic() < end:
                    time.sleep(0.02)
                require(stats()["held"] == 1 and stats()["debits"] == 5 and process.poll() is None,
                        "provider did not hold its committed reply")
                process.kill()
                process.communicate(timeout=8)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=8)
                control("release")
            require(operation("kill-before-reply")["status"] == "sent", "lost in-flight marker")
            print("PASS 08 native process killed after provider commit, before receiving reply")
            require(send(interrupted, "reconcile")["status"] == "success" and stats()["debits"] == 5,
                    "reconcile after crash")
            history = json.loads(aura("journal", "day"))
            recovery = [r for r in history if r.get("operation") == interrupted and r["kind"] == "observation"]
            require([(r["source"],r["status"]) for r in recovery] == [("recovery","unknown"),("query","success")]
                    and state()["kill-before-reply"]["status"] == "paid", "unknown then success")
            print("PASS 09 recover unknown using read-only query")
            require("output=501" in batch("review",501,1) and state()["review"]["status"] == "review"
                    and all(op["request"]["order"] != "review" for op in ops()), "review emitted an intent")
        counters = stats()
        online = aura("replay", "day")
        require(stats() == counters, "replay contacted live provider")
    offline = aura("replay", "day")
    require(offline == online and offline.startswith("match run=day") and stats() == counters, "offline replay")
    print("PASS 10 replay online/offline, provider counters unchanged (" + policy + ")")
    return {"journal":json.loads(aura("journal","day")), "ops":ops(), "state":state(), "replay":offline,
            "provider":{k:counters[k] for k in ("charges","queries","debits","receipts")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--seeds", type=Path, help="directory of closed empty provider ledgers")
    parser.add_argument("--report", type=Path, help="write canonical logical observations")
    parser.add_argument("--image", type=Path, help="export closed idempotent run image for offline replay")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura17-payments-") as folder:
        result = {}
        for policy in ("idempotent","manual"):
            root = Path(folder) / policy
            root.mkdir()
            result[policy] = exercise(args.exe.resolve(strict=True), root, policy,
                                      args.seeds / (policy + ".db") if args.seeds else None)
            if args.image and policy == "idempotent":
                shutil.copyfile(root / "project/project.aura", args.image)
        data = (json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",",":")) + "\n").encode()
        if args.report:
            args.report.write_bytes(data)
        print("logical-sha256=" + hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
