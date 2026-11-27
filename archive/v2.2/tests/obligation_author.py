"""Repeat the Codex broker sessions byte for byte and execute the admitted production shop."""
import argparse
import hashlib
import json
import re
import tempfile
from pathlib import Path

from stand import Project, ROOT, require, save


def replay_session(project, sid, revision, goal_file, model_file, target=None):
    rows = [json.loads(line) for line in (ROOT / "evidence/ai" / (sid + ".jsonl")).read_text(encoding="utf-8").splitlines()]
    opening, admission = rows[0], rows[-1]
    require(opening["actor"] == "owner" and opening["action"] == "OPEN", "owner grant missing")
    issued = json.loads(opening["result"])
    goal = (ROOT / "demo" / goal_file).read_text(encoding="utf-8").strip()
    require(issued["goal"] == goal and issued["provider"] == "Codex", "different author task")
    params = [sid, issued["provider"], goal]
    if target:
        params.append(ROOT / "demo" / target)
    project.run("session", *params)
    checks = []
    with project.broker(sid) as send:
        for n, row in enumerate(rows[1:-1], 1):
            require(row["actor"] == "Codex", "non-author action in proposal")
            response = send(row["action"])
            require(response == row["result"], f"{sid} response {n} differs: {row['action'][:80]}")
            if row["action"] == "CHECK":
                checks.append(response)
    require(len(checks) == 2 and checks[0].endswith("REJECTED"), "missing independent counterexample")
    counterexample = ('case="refused-releases-each-unit-once"' if sid == "create" else 'case="injected-publish-fault"')
    require(counterexample in checks[0], "unexpected negative control")
    match = re.fullmatch(r"ADMIT ([0-9a-f]{64})", admission["action"])
    require(match and admission["actor"] == "owner" and admission["result"] == revision, "invalid admission")
    identity = match[1]
    require(checks[-1].endswith("READY candidate=" + identity) and
            rows[-2]["result"] == "status=READY candidate=" + identity, "candidate did not pass")
    project.run("admit", sid, identity, revision)
    require([json.loads(line) for line in project.run("history", sid).splitlines()] == rows, "native history diverged")
    require(project.data("inspect", revision) == json.loads((ROOT / "demo" / model_file).read_bytes()),
            "the admitted model is different from the delivered shop")
    return {"candidate": identity, "requests": len(rows) - 2}


def exercise(exe, payment, work):
    p = Project(exe, work)
    p.run("init-empty", ROOT / "demo/shop22-template.json")
    p.register(payment, ROOT / "demo/pay-manifest.json", timeout=5000)
    result = {"create": replay_session(p, "create", "R1", "shop22-task.txt", "shop22.json")}
    result["fixture"] = replay_session(p, "fixture", "R2", "shop22-fault-task.txt", "shop22-faults.json",
                                       "shop22-fault-contract.json")
    p.run("deploy", "authored-shop")
    p.run("s-start", "shop", "R1")
    ledger = work / "payments.bin"
    ledger.touch()
    p.grant("payment", ledger, write=True)
    # Those IDs also show that the customer's revision is free from the fixture's injected failures.
    for serial, identity, sku in ((1, "publish-fault", "cup"), (2, "release-fault", "kit")):
        payload = save(work / "request.json", {"id": identity, "sku": sku, "qty": 1})
        require(p.data("s-submit", "shop", "user", str(serial), "order", payload)["status"] == "accepted", "ingress failed")
        p.run("s-drain", "shop")
    status = p.data("s-status", "shop")
    orders = status["state"]["orders"]
    require(status["pending"] == 0 and orders["publish-fault"]["status"] == "paid" and
            orders["release-fault"]["status"] == "declined" and status["state"]["stock"] == {"tea": 1, "cup": 3, "kit": 2},
            "the admitted AI program did not conserve stock")
    require(status["state"]["notices"] == {"publish-fault": "paid", "release-fault": "declined"},
            "missing customer notifications")
    result["stock"] = status["state"]["stock"]
    result["orders"] = {k: v["status"] for k, v in orders.items()}
    result["replay"] = p.run("s-replay", "shop")
    require("match app=shop" in result["replay"], "admitted shop does not replay")
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("payment", type=Path, nargs="?")
    cli.add_argument("--report", type=Path)
    args = cli.parse_args()
    exe = args.exe.resolve(strict=True)
    payment = (args.payment or exe.parent / "adapters" / ("aura-payment" + exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura22-author-") as folder:
        result = exercise(exe, payment, Path(folder))
    report = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if args.report:
        args.report.write_bytes(report)
    print("PASS 16 native AI broker, independent counterexamples, admissions, live payment and compensation")
    print(report.decode().strip())
    print("public-report-sha256=" + hashlib.sha256(report).hexdigest())
