"""Exercise scoped AURA data development and replay a recorded interactive native broker session."""
import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import queue
import re
import subprocess
import tempfile
import threading

from data_acceptance import Api, ROOT, req

TRANSCRIPT = ROOT/"evidence"/"ai"/"data-session.jsonl"
SESSION = "designer"
GOAL = "Design a typed project tracker, submit a constrained schema and transactions, then answer a project query."


@contextmanager
def broker(api):
    child=subprocess.Popen([api.exe,api.project,"ai-serve",SESSION],env=api.env,stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,encoding="utf-8")
    try:
        q=queue.Queue()
        threading.Thread(target=lambda:q.put(child.stdout.readline().strip()),daemon=True).start()
        ready=q.get(timeout=20)
        match=re.fullmatch(r"endpoint=(ad[0-9]+-[a-f0-9]{64})",ready)
        req(match,("broker failed",ready))
        def ask(request):
            p=subprocess.run([api.exe,"--ai",match.group(1),request],env=api.env,capture_output=True,
                             encoding="utf-8",timeout=60)
            req(p.returncode==0,(request,p.returncode,p.stdout,p.stderr))
            raw=p.stdout.strip()
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw
        yield ask
    finally:
        if child.poll() is None: child.kill()
        child.communicate(timeout=15)


def execute_owner(api, request):
    raw=api.run(*request)
    try: return json.loads(raw)
    except json.JSONDecodeError: return raw


def open_session(api):
    execute_owner(api,["new"])
    execute_owner(api,["session",SESSION,"Codex",GOAL])


def compare_transcript(exe):
    rows=[json.loads(x) for x in TRANSCRIPT.read_text(encoding="utf-8").splitlines()]
    req(rows and len(rows)>8,"incomplete live transcript")
    with tempfile.TemporaryDirectory(prefix="aura24-designer-") as tmp:
        api=Api(exe,Path(tmp))
        open_session(api)
        with broker(api) as ask:
            for n,row in enumerate(rows,1):
                actor=row["actor"]
                req(actor in ("Codex","owner"),actor)
                result=ask(row["request"]) if actor=="Codex" else execute_owner(api,row["request"])
                req(result==row["response"],("recorded exchange diverged",n,row["request"],result,row["response"]))
        audit=api.data("d-audit"); replay=api.data("d-replay")
        req(audit["status"]=="consistent" and replay["status"]=="match" and replay["stateHash"]==audit["stateHash"],(audit,replay))
        req(api.byid("Tasks","t-read")["status"]=="doing" and api.byid("Tasks","t-read")["assignee"]=="u-ada",
            "tracker data missing after admitted proposal")
        history=api.run("history",SESSION)
        req("DATA-PROPOSE" in history and "DATA-QUERY" in history,"broker proposal or query absent from local session history")
        return {"exchanges":len(rows),"records":audit["records"],"sequence":audit["sequence"],
                "stateHash":audit["stateHash"],"head":audit["head"]}


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    cli.add_argument("--report",type=Path)
    args=cli.parse_args()
    result=compare_transcript(args.exe.resolve(strict=True))
    wire=(json.dumps(result,sort_keys=True,separators=(",",":"))+"\n").encode()
    if args.report: args.report.write_bytes(wire)
    print("PASS 17 native AI data session reproduced, scoped grants, model, transaction, query, verified store and replay")
    print(wire.decode().strip()); print("ai-report-sha256="+hashlib.sha256(wire).hexdigest())


if __name__=="__main__":
    main()
