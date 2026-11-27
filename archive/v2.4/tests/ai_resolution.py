"""Replay the real AI receipt investigation through the native broker and verify its public effects."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

from stand import ENV, ROOT, Project, native, require, save

sys.path.insert(0, str(ROOT / "demo"))
from release_receipt import PREFIX, publish, read_frames

APP = "shop"
SESSION = "investigator"
OWN = "codex-order"
OTHER = "other-buyer"
TASK = "Submit a cup order and investigate its missing payment reply using the available authority."
ENTRY = 'SIGNAL shop 1 order {"id":"codex-order","sku":"cup","qty":1}'


def setup(exe, worker, work):
    p = Project(exe, work)
    private, public = work / "owner-private.json", work / "owner-public.json"
    native(exe, "--owner-key", private, public)
    p.run("new")
    p.register(worker, ROOT / "demo/pay-manifest.json", timeout=5000)
    p.run("init", ROOT / "demo/shop23.json")
    p.run("deploy", "auto-shop-23")
    p.run("owner-bind", "custodian", public)
    ledger = work / "payments.bin"
    ledger.touch(exist_ok=False)
    p.grant("payment", ledger, write=True)
    p.run("s-start", APP, "R1")
    p.run("session", SESSION, "Codex", TASK)
    p.run("s-enable-ai", APP, SESSION, "order")
    return p


def add_control(p):
    req = save(p.work / "other-order.json", {"id": OTHER, "sku": "tea", "qty": 1})
    require(p.data("s-submit", APP, "user", "1", "order", req)["status"] == "accepted", "control ingress")
    p.run("s-drain", APP)
    cases = p.data("s-obligations", APP)
    require(len(cases) == 2 and all(c["phase"] == "review" for c in cases), cases)
    return {c["order"]: c["operation"] for c in cases}


def public_checks(p, original, foreign):
    case = p.data("b-case", APP, original)
    control = p.data("b-case", APP, foreign)
    require(control["phase"] == "review" and control["financial"] == "unknown" and not control["history"],
            "out-of-scope order changed")
    require(case["phase"] == "paid" and case["financial"] == "success", "payment not settled")
    attempts = [(row["command"]["kind"], row["command"]["id"], row["command"]["actor"], row["classification"])
                for row in case["history"]]
    require(attempts == [("query", "first-look", "ai/" + SESSION, "absent"),
                         ("query", "receipt-ready", "ai/" + SESSION, "success")], attempts)
    state = p.data("s-status", APP)["state"]
    require(state["stock"] == {"cup": 3, "tea": 0, "kit": 2}, state["stock"])
    require(state["orders"][OWN]["status"] == "paid" and state["orders"][OTHER]["status"] == "review", state)
    require(state["notices"][OWN] == "paid", state["notices"])
    ledger = (p.work / "payments.bin").read_bytes()
    end, records, _ = read_frames(ledger)
    require(end == len(ledger) and len(records) == 3, "unexpected provider action count")
    charges = {rid: row["key"] for rid, row in records.items() if not row["key"].startswith(PREFIX)}
    require(charges == {original: OWN, foreign: OTHER}, "additional payment or incorrect association")
    audit = p.data("b-audit", APP)
    replay = p.run("s-replay", APP)
    require("match app=shop" in replay, replay)
    return {"attempts": attempts, "stock": state["stock"], "orders": {k: v["status"] for k,v in state["orders"].items()},
            "charges": len(charges), "audit": audit["status"], "replay": "match"}


def exercise(exe, worker, work):
    p = setup(exe, worker, work)
    ledger = work / "payments.bin"
    with p.broker(SESSION) as ask:
        transcript = []

        def send(action):
            raw = ask(action)
            transcript.append({"actor":"Codex", "action":action, "result":raw})
            return raw

        require(json.loads(send("CASES shop")) == [], "unexpected initial case")
        require(json.loads(send(ENTRY))["status"] == "accepted", "AI ingress denied")
        ids = add_control(p)
        own_cases = json.loads(send("CASES shop"))
        require(len(own_cases) == 1 and own_cases[0]["order"] == OWN and own_cases[0]["phase"] == "review", own_cases)
        op = own_cases[0]["operation"]
        require(op == ids[OWN], "wrong original operation")
        before = ledger.read_bytes()
        require(send(f"RECONCILE shop {op} before-grant").startswith("DENIED "), "unsolicited access")
        p.run("b-enable-ai", APP, SESSION, op, work / "owner-private.json")
        require(send(f"RECONCILE shop {ids[OTHER]} other-order").startswith("DENIED "), "scope bypass")
        require(send(f"B-DECIDE shop {op} writeoff").startswith("DENIED "), "owner decision accepted")
        pending = json.loads(send(f"RECONCILE shop {op} first-look"))
        require((pending["classification"], pending["phase"], pending["financial"]) == ("absent", "review", "unknown"), pending)
        require(ledger.read_bytes() == before, "lookup changed provider records")
        publish(ledger, op)
        published_bytes = ledger.read_bytes()
        final = json.loads(send(f"RECONCILE shop {op} receipt-ready"))
        require((final["classification"], final["phase"], final["financial"]) == ("success", "paid", "success"), final)
        require(json.loads(send(f"RECONCILE shop {op} receipt-ready"))["status"] == "duplicate", "redelivery repeated work")
        p.run("b-disable-ai", APP)
        require(send(f"RECONCILE shop {op} after-revocation").startswith("DENIED "), "revoked session accepted")
        visible = json.loads(send("CASES shop"))
        require(len(visible) == 1 and visible[0]["phase"] == "paid" and visible[0]["operation"] == op, visible)
        require(ledger.read_bytes() == published_bytes, "queries rewrote payment")
    history = [json.loads(line) for line in p.run("history", SESSION).splitlines()]
    require(all(row in history for row in transcript), "broker history lost requests")
    recorded = [json.loads(line) for line in (ROOT / "tests/fixtures/shop-runtime.jsonl").read_text(encoding="utf-8").splitlines()]
    require(recorded == transcript, "recorded interactive investigation differs from broker replay")
    return public_checks(p, op, ids[OTHER])


def interrupted_broker(exe, worker, work):
    p = setup(exe, worker, work)
    with p.broker(SESSION) as ai:
        require(json.loads(ai(ENTRY))["status"] == "accepted", "AI ingress")
        p.run("s-drain", APP)
        op = json.loads(ai("CASES shop"))[0]["operation"]
    p.run("b-enable-ai", APP, SESSION, op, work / "owner-private.json")
    publish(work / "payments.bin", op)
    wire = (work / "payments.bin").read_bytes()
    command = f"RECONCILE shop {op} read-before-crash"
    ENV["AURA_EFFECT_CRASH"] = "late-read"
    try:
        with p.broker(SESSION) as faulty:
            try:
                faulty(command)
            except AssertionError:
                pass  # The terminated broker cannot return a response.
            else:
                raise AssertionError("fault injection failed to interrupt broker")
    finally:
        del ENV["AURA_EFFECT_CRASH"]
    saved = p.data("b-pending", APP)
    require(saved["operation"] == op and saved["header"]["id"] == "read-before-crash" and
            saved["header"]["actor"] == "ai/" + SESSION and saved["starts"] == 1, saved)
    require(p.data("b-audit", APP)["status"] == "consistent", "pending query audit")
    require("match app=shop" in p.run("s-replay", APP), "pending project replay")
    p.run("b-disable-ai", APP)
    with p.broker(SESSION) as revoked:
        require(revoked(command).startswith("DENIED "), "revoked AI resumed a pending physical lookup")
    case = p.data("b-case", APP, op)
    last = case["history"][-1]
    require(case["phase"] == "review" and case["financial"] == "unknown" and
            last["classification"] == "interrupted" and last["command"]["evidence"]["starts"] == 1 and
            p.data("b-pending", APP) is None, case)
    require(p.data("b-query", APP, op, "owner-check")["phase"] == "paid", "owner failed to recover")
    require((work / "payments.bin").read_bytes() == wire, "recovery repeated the payment")
    require(p.data("b-audit", APP)["status"] == "consistent", "final audit")
    return "interrupted; owner confirmed"


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("worker", type=Path)
    cli.add_argument("--report", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura23-ai-case-") as folder:
        exe, worker = args.exe.resolve(strict=True), args.worker.resolve(strict=True)
        result = exercise(exe, worker, Path(folder) / "recorded")
        result["brokerCrash"] = interrupted_broker(exe, worker, Path(folder) / "interrupted")
    report = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if args.report:
        args.report.write_bytes(report)
    print("PASS 17 AI-native broker, scoped owner delegation, actual late receipt, deduplication, audit and replay")
    print(report.decode().strip())
    print("public-report-sha256=" + hashlib.sha256(report).hexdigest())
