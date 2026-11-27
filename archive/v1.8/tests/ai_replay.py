"""Replay the actual author's recorded session through a new native broker."""
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
EXE = Path(sys.argv[1]).resolve(strict=True)


def run(*args):
    p = subprocess.run([EXE,*args],capture_output=True,encoding="utf-8",timeout=20,check=True)
    return p.stdout.rstrip("\n")


def need(ok, msg):
    if not ok:
        raise AssertionError(msg)


with tempfile.TemporaryDirectory(prefix="aura18-ai-") as wd:
    project = Path(wd)/"project"
    rows = [json.loads(line) for line in (ROOT/"evidence/ai/author.jsonl").read_text("utf-8").splitlines()]
    need(rows[0]["actor"]=="owner" and rows[0]["action"]=="OPEN","missing session opening")
    opened = json.loads(rows[0]["result"])
    run(project,"init-empty",ROOT/"demo/desk-template.json")
    run(project,"session","author",opened["provider"],opened["goal"])
    broker = subprocess.Popen([EXE,project,"ai-serve","author"],stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,encoding="utf-8")
    try:
        ready=queue.Queue()
        threading.Thread(target=lambda:ready.put(broker.stdout.readline().strip()),daemon=True).start()
        token=re.fullmatch(r"endpoint=(ad18-[a-f0-9]{64})",ready.get(timeout=15))[1]
        for n,row in enumerate(rows[1:-1],2):
            need(row["actor"]==opened["provider"],"unexpected actor")
            result=run("--ai",token,row["action"])
            need(result==row["result"].rstrip("\n"),f"transcript mismatch at {n}")
        selected={r["action"].split()[1] for r in rows if r["action"].startswith("USE ")
                  and r["result"].startswith("draft=")}
        need(selected=={"buy","load","measure"},"author did not select all three operations")
        need(any(r["action"]=="ACCESS" and r["result"]=="[]" for r in rows),"authority query missing")
        need(run("--ai",token,"ACCESS")=="[]","design-time grant leaked")
        for request in ("GRANT R1 billing {}","REVOKE R1 documents","DEPLOY instance",
                        "DISPATCH day 1",'USE load "billing"', 'USE settled "billing"'):
            need(run("--ai",token,request).startswith("DENIED"),"provider changed owner authority")
    finally:
        broker.kill()
        broker.communicate(timeout=10)
    end=rows[-1]
    need(end["actor"]=="owner" and end["result"]=="R1","missing owner admission")
    digest=re.fullmatch(r"ADMIT ([a-f0-9]{64})",end["action"])[1]
    need(run(project,"admit","author",digest,"R1").startswith("accepted=R1"),"candidate mismatch")
    need(json.loads(run(project,"inspect","R1"))==json.loads((ROOT/"demo/desk.json").read_bytes()),
         "reconstructed model differs")
    print(f"PASS 12 replayed {len(rows)-2} author calls, exact checked candidate {digest}")
