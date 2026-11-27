"""Reproduce both recorded AI sessions against a new project and native broker."""
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo"
EVIDENCE = ROOT / "evidence/ai"
EXE = Path(sys.argv[1]).resolve(strict=True)
ENV = {k:v for k,v in os.environ.items() if k not in ("AURA_CRASH","AURA_EFFECT_CRASH")}


def call(*args, code=0):
    p = subprocess.run([EXE,*args], capture_output=True, encoding="utf-8", env=ENV, timeout=20)
    if p.returncode != code:
        raise AssertionError(f"{args[1:]} exited {p.returncode}: {p.stderr} {p.stdout}")
    return p.stdout.rstrip("\n")


def check(value, message):
    if not value:
        raise AssertionError(message)


def session(project, sid, revision, filename):
    lines = (EVIDENCE / (sid + ".jsonl")).read_text(encoding="utf-8").splitlines()
    rows = [json.loads(line) for line in lines]
    check(rows[0]["actor"] == "owner" and rows[0]["action"] == "OPEN", "missing owner opening")
    opened = json.loads(rows[0]["result"])
    contract = [DEMO/"payment-c2.json"] if sid == "improve" else []
    call(project,"session",sid,opened["provider"],opened["goal"],*contract)
    server = subprocess.Popen([EXE, project, "ai-serve", sid], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, encoding="utf-8", env=ENV)
    try:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(server.stdout.readline().strip()), daemon=True).start()
        hello = re.fullmatch(r"endpoint=(ad17-[0-9a-f]{64})", ready.get(timeout=10))
        check(hello, "broker startup")
        for n,row in enumerate(rows[1:-1],2):
            check(row["actor"] == opened["provider"], "unrecognized actor")
            actual = call("--ai", hello[1], row["action"])
            check(actual == row["result"].rstrip("\n"), f"{sid} line {n}: reply differs")
        for forbidden in ["BIND service", "SETCAP payment", "CONTRACT {}", "DISPATCH x", "ADMIT fake"]:
            check(call("--ai",hello[1],forbidden).startswith("DENIED"), "owner command accepted")
    finally:
        server.kill()
        server.communicate(timeout=10)
    admission = rows[-1]
    check(admission["actor"] == "owner" and admission["result"] == revision, "wrong owner admission")
    matched = re.fullmatch(r"ADMIT ([a-f0-9]{64})", admission["action"])
    check(matched, "missing admitted candidate")
    check(call(project,"admit",sid,matched[1],revision).startswith("accepted="+revision+" "), "admission")
    check(json.loads(call(project,"inspect",revision)) == json.loads((DEMO/filename).read_text("utf-8")),
          "published model differs")
    actions = [r["action"] for r in rows]
    check(any(a.startswith("INTENTS place ") for a in actions) and "CHECK" in actions and "GET" in actions,
          "no recorded strategy edit and assessment")
    if sid == "improve":
        check(any(r["action"]=="CHECK" and "SCENARIOS=FAIL" in r["result"] for r in rows),
              "missing contract counterexample")
        check(any(r["action"].startswith("COMPARE ") and "DIFFERENT " in r["result"] for r in rows),
              "missing concrete comparison")
    print(f"PASS 12 {sid}: {len(rows)-2} provider interactions reproduced, {revision} admitted {matched[1]}")


with tempfile.TemporaryDirectory(prefix="aura17-history-") as temp:
    project = Path(temp)/"project"
    call(project,"init-empty", DEMO/"orders-template.json")
    session(project,"author","R1","orders-r1.json")
    session(project,"improve","R2","orders.json")
    check(call(project,"head") == "R2","wrong final head")
