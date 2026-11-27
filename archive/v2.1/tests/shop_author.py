"""Replay both independent author sessions, run their shop, and verify its upgrade."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

from stand import ROOT, Project, native, require, save


def reconstruct(project, session, revision, contract=None):
    journal = ROOT / "evidence" / "ai" / (session + ".jsonl")
    rows = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    opening, admission = rows[0], rows[-1]
    require((opening["actor"], opening["action"]) == ("owner", "OPEN"), "missing owner task")
    task = json.loads(opening["result"])
    args = [session, task["provider"], task["goal"]]
    if contract:
        args.append(contract)
    require(project.run("session", *args) == f"session={session} base={task['base']}", "wrong base")
    require(task["base"] == ("-" if revision == "R1" else "R1"), "unexpected owner revision")

    checks = []
    with project.broker(session) as send:
        for number, row in enumerate(rows[1:-1], 1):
            require(row["actor"] == task["provider"], "unexpected broker actor")
            action = row["action"]
            reply = send(action)
            require(reply == row["result"], f"{session} action {number} diverged: {action[:75]}")
            if action == "CHECK":
                checks.append(reply)
    match = re.fullmatch(r"ADMIT ([0-9a-f]{64})", admission["action"])
    require(match and admission["actor"] == "owner" and admission["result"] == revision, "invalid admission")
    identity = match[1]
    require(checks and checks[-1].endswith("READY candidate=" + identity), "candidate did not pass CHECK")
    require(rows[-2]["action"] == "STATUS" and rows[-2]["result"] == "status=READY candidate=" + identity,
            "candidate did not reach READY")
    if revision == "R1":
        require(len(checks) == 1 and any(row["action"].startswith("ROUTES ") for row in rows) and
                any(row["action"].startswith("LINK payment ") for row in rows), "missing initial design")
    else:
        require(len(checks) == 2 and checks[0].endswith("REJECTED") and
                'step=5 event="settle"' in checks[0] and
                'expected={"notes":[{"message":"receipt-ready","order":"A"}]}' in checks[0] and
                'actual={"notes":[{"message":"paid","order":"A"}]}' in checks[0], "missing R2 counterexample")
    require(project.run("admit", session, identity, revision) == f"accepted={revision} candidate={identity}",
            "owner admission diverged")
    actual = [json.loads(line) for line in project.run("history", session).splitlines()]
    require(actual == rows, "owner or broker journal diverged")
    model = json.loads((ROOT / "demo" / ("shop-" + revision.lower() + ".json")).read_bytes())
    require(project.data("inspect", revision) == model, "admitted model differs from the distributed revision")
    return identity


def order(key):
    return {"id": key, "sku": "cup", "qty": 1}


def submit(project, serial, key):
    payload = save(project.work / "order.json", order(key))
    return project.data("s-submit", "shop", "user", str(serial), "order", payload)


def paid_order(project, key, text, expected_state):
    project.run("s-drain", "shop")
    view = project.data("s-status", "shop")
    expected_state["stock"]["cup"] -= 1
    expected_state["orders"][key] = {"qty": 1, "sku": "cup", "status": "paid", "total": 90}
    expected_state["notices"][key] = text
    require(view["pending"] == 0 and view["state"] == expected_state, "incorrect state after order " + key)
    pubs = project.data("s-results", "shop")
    require([r["route"] for r in pubs] == ["order", "charge", "notice"], "unexpected publication chain")
    charge = pubs[1]
    require(charge["origin"] == "adapter:pay-v1" and charge["status"] == "success" and
            charge["result"] == {"code": "ok", "order": key, "amount": 90}, "incorrect external receipt")
    require(charge["delivery"]["output"] == {"notes": [{"order": key, "message": text}]},
            "incorrect settlement notification")
    require(all(t["phase"] == "published" for t in project.data("s-tasks", "shop")), "unfinished tasks")


def exercise(exe, payment, work, artifact):
    p = Project(exe, work)
    p.run("init-empty", ROOT / "demo/shop-template.json")
    p.register(payment, ROOT / "demo/pay-manifest.json", timeout=5000)
    first = reconstruct(p, "create", "R1")
    p.run("deploy", "shop-demo")
    p.run("s-start", "shop", "R1")
    ledger = work / "ledger.bin"
    ledger.touch()
    config = save(work / "payment-grant.json", {"resource": str(ledger.resolve()), "allowWrite": True, "maxBytes": 4096})
    p.run("grant", "R1", "payment", config)
    require(submit(p, 1, "A")["status"] == "accepted", "R1 refused order")
    initial = p.data("inspect", "R1")["initial"]
    expected = deepcopy(initial)
    paid_order(p, "A", "paid", expected)

    # Reuse A to test an authorized producer and business deduplication together.
    payload = json.dumps(order("A"))
    first_signal = f"SIGNAL shop 1 order {payload}"
    next_signal = f"SIGNAL shop 2 order {payload}"
    with p.broker("create") as ai:
        before = ai(first_signal)
        require(before.startswith("DENIED"), "producer was available before issuance")
        p.run("s-enable-ai", "shop", "create", "order")
        outside = ai('SIGNAL shop 1 archive "A"')
        require(outside.startswith("DENIED"), "producer could use a different public ingress")
        authorized = json.loads(ai(first_signal))
        require(authorized["status"] == "accepted", "owner-issued producer failed")
        p.run("s-disable-ai", "shop")
        revoked = ai(next_signal)
        require(revoked.startswith("DENIED"), "revoked producer remained active")
        for _ in range(33):
            require(ai(next_signal) == revoked, "revoked retry changed its answer")
    audit = [json.loads(line) for line in p.run("history", "create").splitlines()]
    signals = [row for row in audit if row["action"].startswith("SIGNAL ")]
    require(len(signals) == 32 and all(row["result"] == revoked for row in signals) and
            any(row["action"].startswith("ADMIT ") for row in audit), "bounded ingress audit lost design history")
    p.run("s-drain", "shop")
    r1 = p.data("s-status", "shop")
    results1 = p.data("s-results", "shop")
    require(r1["state"] == expected and r1["watermarks"] == {"ai": 1, "component": 0, "user": 1} and
            [r["route"] for r in results1] == ["order", "charge", "notice", "order"],
            "duplicate business order emitted a second charge or changed state")
    p.run("s-enable-ai", "shop", "create", "order")

    second = reconstruct(p, "change", "R2", ROOT / "demo/shop-contract-r2.json")
    require(p.data("s-status", "shop")["revision"] == "R1", "admission implicitly upgraded the service")
    p.run("s-pause", "shop")
    archive = work / "archive-r1"
    upgrade = p.data("s-upgrade", "shop", "R2", archive)
    require(upgrade["revision"] == "R2" and upgrade["segment"] == 2, "wrong upgrade checkpoint")
    checkpoint = p.data("s-status", "shop")
    require(checkpoint["state"] == expected and checkpoint["watermarks"] == r1["watermarks"] and
            checkpoint["mode"] == "paused" and checkpoint["published"] == 0, "lost upgrade checkpoint")
    require(p.data("grants", "R2") == [], "R2 inherited physical payment authority")
    p.run("grant", "R2", "payment", config)
    p.run("s-resume", "shop")
    with p.broker("create") as ai:
        expired = ai(next_signal)
        require(expired.startswith("DENIED"), "R1 producer survived the revision change")
    stale = submit(p, 1, "A")
    require(stale == {"status": "stale"} and submit(p, 2, "B")["status"] == "accepted",
            "source sequence was not preserved")
    paid_order(p, "B", "receipt-ready", expected)
    r2 = p.data("s-status", "shop")
    require(r2["revision"] == "R2" and r2["through"] == 3 and
            r2["watermarks"] == {"ai": 1, "component": 0, "user": 2}, "incorrect final revision or cursor")
    chain = p.run("s-chain", "shop", archive)
    require(chain.startswith("match segments=2 "), "live chain mismatch")
    tip = work / "active-tip"
    p.run("export-offline", tip)
    require(native(exe, tip, "s-chain", "shop", archive) == chain, "exported offline chain diverged")
    require(json.loads(native(exe, archive, "s-status", "shop"))["state"] == r1["state"], "archive state differs")
    if artifact:
        artifact.mkdir(parents=True, exist_ok=True)
        for segment in (archive, tip):
            destination = artifact / segment.name
            destination.mkdir(exist_ok=True)
            shutil.copyfile(segment / "project.aura", destination / "project.aura")
        require(native(exe, artifact / tip.name, "s-chain", "shop", artifact / archive.name) == chain,
                "saved archive and tip do not replay")
    return {"candidates": {"R1": first, "R2": second}, "R1": {"status": r1, "results": results1},
            "R2": {"status": r2, "results": p.data("s-results", "shop")}, "upgrade": upgrade, "stale": stale,
            "signals": {"unissued": before, "outsideIngress": outside, "issued": authorized, "revoked": revoked,
                        "previousRevision": expired}, "chain": chain}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("payment", type=Path, nargs="?")
    cli.add_argument("--artifact", type=Path, help="directory for the offline archive-r1 and active-tip images")
    cli.add_argument("--report", type=Path, help="write the deterministic public results as JSON")
    args = cli.parse_args()
    exe = args.exe.resolve(strict=True)
    payment = (args.payment or exe.parent / "adapters" / ("aura-payment" + exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura21-shop-") as tmp:
        report = exercise(exe, payment, Path(tmp), args.artifact)
    wire = (json.dumps(report, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_bytes(wire)
    print("PASS shop authoring, scoped AI events, live revision upgrade and offline replay")
    print(report["chain"])
    print("public-report-sha256=" + hashlib.sha256(wire).hexdigest())
