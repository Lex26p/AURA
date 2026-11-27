"""End-to-end owner, application, file and payment acceptance on the shipped executable."""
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

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "demo/payment_service.py"


def require(condition, why):
    if not condition:
        raise AssertionError(why)


def call(*args, code=0, **kwargs):
    result = subprocess.run(args, capture_output=True, encoding="utf-8", timeout=25, **kwargs)
    if result.returncode != code:
        raise AssertionError(f"{args[1:]} exited {result.returncode}: {result.stdout} {result.stderr}")
    return (result.stdout + result.stderr).strip()


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True), encoding="utf-8")
    return path


@contextlib.contextmanager
def provider(db):
    proc = subprocess.Popen([sys.executable, SERVICE, "serve", db, "--service", "desk",
                             "--policy", "idempotent", "--port", "0"], encoding="utf-8",
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put((proc.stdout.readline(),proc.stdout.readline())),
                         daemon=True).start()
        port, generation = ready.get(timeout=12)
        require(port.startswith("port=") and generation.startswith("service=svc-"), "provider startup")
        yield port.strip()[5:]
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.communicate(timeout=10)


def exercise(exe, tmp):
    project, db = tmp/"project", tmp/"ledger.db"
    root = tmp/"files"
    root.mkdir()
    (root/"policy.txt").write_bytes(b"approved\n")
    (root/"unicode.txt").write_bytes("счёт\n".encode("utf-8"))
    (root/"invalid.txt").write_bytes(bytes([255]))
    (root/"oversize.txt").write_bytes(b"x"*33)
    (tmp/"outside.txt").write_bytes(b"OUTSIDE")
    env = {k:v for k,v in os.environ.items() if k not in ("AURA_CRASH","AURA_EFFECT_CRASH")}
    def aura(*args, code=0):
        return call(exe, project, *args, code=code, env=env)
    def data(*args):
        return json.loads(aura(*args))
    def cmd(event, input_value, **kwargs):
        return aura("batch","day",save(tmp/"input.json",[{"event":event,"input":input_value}]),**kwargs)
    def ops():
        return data("ops","day")
    def intent(event, payload):
        old_ids = {r["id"] for r in ops()}
        require("status=ok" in cmd(event,payload), "event failed: "+event)
        created = [r for r in ops() if r["id"] not in old_ids]
        require(len(created)==1 and created[0]["status"]=="prepared", "durable intent")
        return created[0]["id"]
    def dispatch(key):
        return data("dispatch","day",key)
    def file_result(name,event="load"):
        return dispatch(intent(event,{"path":name}))
    def state():
        return data("state","day")
    def svc(verb,*args):
        return call(sys.executable,SERVICE,verb,db,*args)

    model = json.loads((ROOT/"demo/desk.json").read_bytes())
    absent = json.loads(json.dumps(model))
    absent["capabilities"]["documents"]["adapter"] = "undeclared-v1"
    require("STRUCTURE=FAIL" in aura("verify",save(tmp/"unknown.json",absent),code=2),
            "unknown adapter was accepted")
    print("PASS 03 undeclared adapter rejected")
    aura("init",ROOT/"demo/desk.json")
    aura("deploy","desk-demo")
    aura("start","day","R1")
    before = state()
    require("permission" in cmd("load",{"path":"policy.txt"},code=1).lower()
            and not ops() and state()==before, "ungranted operation changed state")
    print("PASS 04 declaration alone does not grant access")

    config = {"root":str(root),"files":["policy.txt","unicode.txt","missing.txt","invalid.txt","oversize.txt"],
              "maxBytes":32}
    filegrant = save(tmp/"read.json",config)
    with provider(db) as port:
        paygrant = tmp/"pay.json"
        svc("grant-config","--port",port,"--max-amount","100","--output",paygrant)
        private = json.loads(paygrant.read_bytes())
        secret_path = Path(private["keyFile"])
        original_key = secret_path.read_bytes()
        for cap, cfg in (("documents",filegrant),("sizes",filegrant),("billing",paygrant)):
            aura("grant","R1",cap,cfg)
        grants = data("grants","R1")
        require({(g["adapter"],g["operation"]) for g in grants}==
                {("file-v1","read"),("file-v1","stat"),("payment-v1","charge")}, "descriptor registry")
        public = json.dumps(grants)
        require(str(root) not in public and "keyFile" not in public and "keyDigest" not in public
                and original_key.strip() not in (project/"project.aura").read_bytes(), "exposed binding secret")
        print("PASS 01 two adapter types, three separately granted operations")
        require("status=error" in cmd("buy",{"order":"premature","amount":65}), "missing approval")
        note = file_result("policy.txt")
        require(note["outcome"]=={"code":"ok","content":"approved\n","size":9}
                and state()["document"]=="approved\n", "read callback")
        metadata = file_result("policy.txt","measure")
        require(metadata["outcome"]=={"code":"ok","content":"","size":9} and state()["bytes"]==9,
                "metadata must not disclose content")
        before = state()
        require("permission" in cmd("buy",{"order":"capped","amount":101},code=1).lower()
                and before==state(),"payment exceeded grant")
        payment = intent("buy",{"order":"use-18","amount":65})
        svc("fault","drop-after")
        require(dispatch(payment)["status"]=="unknown" and state()["payment"]=="unknown", "lost response")
        require(json.loads(svc("stats"))["debits"]==1,"payment was not committed")
        final = data("reconcile","day",payment)
        require(final["status"]=="success" and final["outcome"]["receipt"]==state()["receipt"] and
                json.loads(svc("stats"))["debits"]==1, "query must recover existing debit")
        print("PASS 02 read, stat and charge share intent/dispatch/observation and update one application")
        print("PASS 10 lost reply after debit, authenticated reconciliation, one debit")

        require(file_result("unicode.txt")["outcome"]=={"code":"ok","content":"счёт\n","size":9},
                "UTF-8 bytes differ")
        print("PASS 06 exact allowlist, file read and bounded metadata")
        old_count = len(ops())
        denied = cmd("load",{"path":"../outside.txt"})
        require("status=error" in denied and len(ops())==old_count,"traversal created intent")
        require("permission" in cmd("load",{"path":"outside.txt"},code=1).lower()
                and len(ops())==old_count, "unlisted file")
        print("PASS 07 outside path and unlisted leaf rejected")
        for name,code in (("missing.txt","not-found"),("invalid.txt","invalid-utf8"),("oversize.txt","too-large")):
            outcome = file_result(name)
            require(outcome["status"]=="refused" and outcome["outcome"]=={"code":code,"content":"","size":0},
                    "wrong failure for "+name)
        require(file_result("oversize.txt","measure")["outcome"]["code"]=="too-large","stat bypassed limit")
        print("PASS 08 missing file, invalid UTF-8 and size violations are explicit recorded results")

        old = intent("load",{"path":"policy.txt"})
        aura("revoke","R1","documents")
        require("permission" in aura("dispatch","day",old,code=1).lower(),"revoked operation ran")
        aura("grant","R1","documents",filegrant)
        require("generation" in aura("dispatch","day",old,code=1).lower(),"old operation revived")
        print("PASS 05 revocation and regrant do not revive prepared work")
        file_result("policy.txt")
        tampered = intent("buy",{"order":"pin-test","amount":1})
        secret_path.write_bytes(b"0"*64+b"\n" if not original_key.startswith(b"0"*64) else b"1"*64+b"\n")
        counters = json.loads(svc("stats"))
        require(dispatch(tampered)["status"]=="unknown" and json.loads(svc("stats"))==counters, "changed key used")
        secret_path.write_bytes(original_key)
        capdir = root.with_name("original-files")
        root.rename(capdir)
        root.mkdir()
        (root/"policy.txt").write_bytes(b"substitute")
        require(file_result("policy.txt")["outcome"]["code"]=="denied", "replaced root accepted")
        print("PASS binding pins resist key and directory substitution")
        for alias in ("billing","sizes","documents"):
            aura("revoke","R1",alias)
        require(data("grants","R1")==[], "permissions remain after revocation")
        original_replay = aura("replay","day")
        old_state, old_journal = state(), data("journal","day")
    # Only disposable files created by this test are removed.
    shutil.rmtree(root)
    shutil.rmtree(capdir)
    secret_path.unlink()
    require(aura("replay","day")==original_replay and json.loads(svc("stats"))==counters and state()==old_state,
            "offline replay changed state or contacted service")
    online_content = [r["outcome"]["content"] for r in old_journal if r["kind"]=="observation"
                      and "content" in r["outcome"]]
    require("счёт\n" in online_content and "approved\n" in online_content,"missing recorded bytes")
    print("PASS 09 replay after removing both file roots and key, revoking all grants and stopping provider")
    return {"journal":old_journal,"operations":ops(),"state":old_state,"replay":original_replay,
            "provider":{k:counters[k] for k in ("charges","queries","debits","receipts")}}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("executable",type=Path)
    p.add_argument("--report",type=Path)
    p.add_argument("--image",type=Path)
    args=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura18-accept-") as temp:
        root=Path(temp)
        result=exercise(args.executable.resolve(strict=True),root)
        raw=(json.dumps(result,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode()
        if args.report:
            args.report.write_bytes(raw)
        if args.image:
            shutil.copyfile(root/"project/project.aura",args.image)
        print(f"logical-bytes={len(raw)} sha256={hashlib.sha256(raw).hexdigest()}")
