"""Black-box acceptance of the two AURA16 applications; pass the native PE or ELF."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


DEMO = Path(__file__).resolve().parents[1] / "demo"
RECEIPT = re.compile(r"position=(\d+) status=(ok output|error error)=(.*?) state-sha256=([0-9a-f]{64})\Z")


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.write_bytes(encode(value))
    return path


def invoke(exe, project, *arguments, code=0, crash=None):
    env = os.environ.copy()
    env.pop("AURA_CRASH", None)
    if crash:
        env["AURA_CRASH"] = crash
    result = subprocess.run([str(exe), str(project), *map(str, arguments)], env=env,
                            capture_output=True, text=True, encoding="utf-8", timeout=180)
    check(result.returncode == code, f"{arguments[0]} exit {result.returncode}; {result.stderr} {result.stdout}")
    return result.stdout.rstrip("\n")


class Trial:
    def __init__(self, exe, work, label, model):
        self.exe = exe
        self.project = work / label
        self.input_file = work / (label + "-input.json")
        self.log = {"receipts": [], "replays": []}
        result = self.command("verify", model)
        check("SCENARIOS=PASS" in result and "TYPES=PASS" in result, result)
        self.log["validation"] = result
        self.command("init", model)

    def command(self, *args, **options):
        return invoke(self.exe, self.project, *args, **options)

    def start(self, run):
        self.command("start", run, "R1")

    def state(self, run):
        return self.command("state", run)

    def step(self, run, pos, name, value, *, expected=None, error=None):
        write(self.input_file, value)
        response = self.command("step", run, pos, name, self.input_file)
        parsed = RECEIPT.fullmatch(response)
        check(parsed and int(parsed[1]) == pos, response)
        if error is None:
            check(parsed[2] == "ok output" and json.loads(parsed[3]) == expected, response)
        else:
            check(parsed[2] == "error error" and parsed[3] == error, response)
        state = self.state(run)
        check(sha(state.encode("utf-8")) == parsed[4], f"State disagrees with receipt {pos}")
        self.log["receipts"].append({"run": run, "event": name, "inputSHA256": sha(encode(value)),
                                     "receipt": response, "state": json.loads(state)})
        return response

    def replay(self, run, count):
        response = self.command("replay", run)
        check(f"match run={run} revision=R1 steps={count} " in response, response)
        self.log["replays"].append(response)

    def observations(self):
        self.log["imageSHA256"] = sha((self.project / "project.aura").read_bytes())
        return self.log


def summarize(numbers):
    """Independent integer oracle. Buckets are built from Python data, outside the AURA model."""
    buckets = {}
    for x in numbers:
        if x == 0 or abs(x) > 1000 or (x % 2 and x % 5):
            continue
        key = "negative" if x < 0 else ("small" if x < 100 else "large")
        buckets.setdefault(key, []).append(x)
    stats = {}
    for key, items in buckets.items():
        total = sum(items)
        mean = (abs(total) // len(items)) * (-1 if total < 0 else 1)
        stats[key] = dict(count=len(items), sum=total, min=min(items), max=max(items), mean=mean)
    return stats


def analytics(exe, work):
    trial = Trial(exe, work, "analytics", DEMO / "analytics.json")
    numbers = [(i * 7919 + 131 * (i % 29)) % 4001 - 2000 for i in range(100_000)]
    expected = summarize(numbers)
    responses = []
    for run in ("first", "second"):
        trial.start(run)
        responses.append(trial.step(run, 1, "summarize", numbers, expected=expected))
        trial.step(run, 2, "summarize", [], expected={})
        trial.replay(run, 2)
    check(responses[0] == responses[1] and trial.state("first") == trial.state("second"),
          "Equal inputs produced different observations")
    print("PASS analytics: 100000 runtime numbers, two runs and two full replays,", json.dumps(expected, sort_keys=True))
    return trial.observations()


def invoice(order_id, gross, member, coupons):
    if member:
        rate = 20 if gross >= 500 else (10 if gross >= 100 else 5)
    else:
        rate = 5 if gross >= 500 else 0
    paid = gross
    for _ in range(coupons):
        paid -= (paid * rate) // 100
    return dict(id=order_id, gross=gross, paid=paid, saved=gross-paid, rate=rate, status="confirmed")


def orders(exe, work):
    trial = Trial(exe, work, "orders", DEMO / "orders.json")
    run = "book"
    trial.start(run)
    sku = "Датчик-λ/42"
    other = "spare/插"
    def request(ident, member, coupons, *lines):
        return dict(id=ident, member=member, coupons=coupons,
                    lines=[{"sku": key, "quantity": qty} for key, qty in lines])
    trial.step(run, 1, "publish", dict(sku=sku, price=107, stock=30), expected=True)
    trial.step(run, 2, "publish", dict(sku=other, price=53, stock=5), expected=True)
    before = trial.state(run)
    trial.step(run, 3, "place", request("u/拒", True, 2, (sku, 28), (other, 1), (sku, 3)), error="reject:no-stock")
    check(trial.state(run) == before, "Late failure leaked a partial reservation")
    trial.step(run, 4, "place", request("budget", True, 4, (sku, 1)), error="iteration-limit")
    check(trial.state(run) == before, "Exhausted recurrence leaked a reservation")
    trial.step(run, 5, "stock", "SKU-unseen", expected=0)
    success = request("good/23", True, 3, (sku, 2), (other, 1), (sku, 3))
    expected = invoice(success["id"], 5 * 107 + 53, True, 3)
    # Crash during the commit of an event that has already computed its internal recurrence.
    payload = write(trial.input_file, success)
    args = ("step", run, 6, "place", payload)
    trial.command(*args, code=81, crash="before")
    check(trial.state(run) == before, "Pre-publication crash changed the checkpoint")
    trial.replay(run, 5)
    trial.command(*args, code=82, crash="after")
    committed = json.loads(trial.state(run))
    check(committed["inventory"][sku]["stock"] == 25 and committed["inventory"][other]["stock"] == 4,
          "Post-publication crash lost a reservation")
    check(committed["orders"] == {success["id"]: expected}, "Incorrect committed order")
    trial.step(run, 6, "place", success, expected=expected)
    check(json.loads(trial.state(run)) == committed, "Position retry duplicated an order")
    trial.step(run, 7, "place", success, error="reject:duplicate-order")
    maximum = 2**63 - 1
    trial.step(run, 8, "publish", dict(sku="large", price=maximum, stock=1), expected=True)
    huge = request("MAX", True, 2, ("large", 1))
    trial.step(run, 9, "place", huge, expected=invoice("MAX", maximum, True, 2))
    trial.replay(run, 9)
    print(f"PASS orders: atomic shortage, iteration-limit, recovery 81/82, gross={expected['gross']} paid={expected['paid']}, Int64 maximum price")
    return trial.observations()


def failures(exe, work):
    model = json.loads((DEMO / "analytics.json").read_bytes())
    invalid = work / "invalid.json"
    model["functions"]["Sample.selected"]["body"] = ["lit", "Bool", True]
    wrong = invoke(exe, work / "verify", "verify", write(invalid, model), code=2)
    check("TYPES=PASS" in wrong and "SCENARIOS=FAIL" in wrong and "mixed-groups" in wrong, wrong)
    model["functions"]["Sample.selected"]["body"] = ["or", ["lit", "Int", 1], ["lit", "Bool", False]]
    mistyped = invoke(exe, work / "verify", "verify", write(invalid, model), code=2)
    check("TYPES=FAIL" in mistyped, mistyped)
    # Keep the input-dependent upper bound high enough that the shared operation budget wins.
    control = {
        "format": "AURA16", "types": {"State": {"successes": "Int"}}, "stateType": "State",
        "initial": {"successes": 0}, "functions": {}, "events": {"walk": {
            "input": "Int", "result": "Int",
            "next": ["with", ["var", "state"], "successes",
                     ["add", ["get", ["var", "state"], "successes"], ["lit", "Int", 1]]],
            "out": ["iterate", "i", ["lit", "Int", 0], ["var", "input"],
                    ["lt", ["var", "i"], ["var", "input"]], ["add", ["var", "i"], ["lit", "Int", 1]]]}},
        "contract": {"properties": [], "cases": [{"name": "small", "steps": [{"event": "walk", "input": 2, "expect": 2}]}]}}
    trial = Trial(exe, work, "guard", write(work / "guard-model.json", control))
    trial.start("limited")
    trial.step("limited", 1, "walk", 25_000_000, error="resource-limit")
    check(json.loads(trial.state("limited"))["successes"] == 0, "Resource failure changed state")
    trial.step("limited", 2, "walk", 45, expected=45)
    trial.replay("limited", 2)
    print("PASS mutations: wrong logic produced a counterexample, wrong operand rejected by typing; global event budget aborted the long iteration")
    result = trial.observations()
    result.update(logic=wrong, types=mistyped)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--parity", type=Path, help="Write platform-independent observations and closed image hashes")
    opts = parser.parse_args()
    exe = opts.exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura16-scenarios-") as work:
        path = Path(work)
        report = {"analytics": analytics(exe, path), "orders": orders(exe, path), "negative": failures(exe, path)}
        data = encode(report) + b"\n"
        if opts.parity:
            opts.parity.write_bytes(data)
        print("Observation report SHA-256", sha(data))


if __name__ == "__main__":
    main()
