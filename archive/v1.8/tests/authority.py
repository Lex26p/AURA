"""Exercise owner grants, generations and recovery against the native file adapter."""
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def model():
    old, arg = ["var", "state"], ["var", "input"]
    entry = {"input":"Path", "result":"Int", "capability":"docs", "intents":["list","Path",arg],
             "next":["add",old,["lit","Int",1]], "out":old}
    return {"format":"AURA18", "stateType":"Int", "initial":0, "functions":{},
            "types":{"Path":{"path":"Text"}, "File":{"content":"Text","size":"Int","code":"Text"},
                     "Reply":{"request":"Path","result":"File","status":"Text","operation":"Text"}},
            "capabilities":{"docs":{"adapter":"file-v1","operation":"read","request":"Path",
                                    "result":"File","resultEvent":"got","limits":{"maxBytes":128}}},
            "events":{"fetch":entry, "tick":{"input":"Int","result":"Int","next":["add",old,arg],"out":old},
                      "got":{"input":"Reply","result":"Text","next":old,"out":["get",arg,"status"]}},
            "contract":{"properties":[],"cases":[{"name":"fetch","steps":[
                {"event":"fetch","input":{"path":"a.txt"},"expect":0,"intents":[{"path":"a.txt"}]}]}]}}


def exercise(exe, work):
    project = work / "project"
    root = work / "private-physical-root"
    root.mkdir()
    source = root / "a.txt"
    source.write_bytes(b"first")
    env = {k:v for k,v in os.environ.items() if k not in ("AURA_CRASH","AURA_EFFECT_CRASH")}

    def run(*args, code=0, override=None):
        result = subprocess.run([exe,project,*args], capture_output=True, encoding="utf-8",
                                timeout=12, env={**env, **(override or {})})
        check(result.returncode == code, f"{args}: expected {code}, {result.stdout}{result.stderr}")
        return (result.stdout+result.stderr).strip()

    def write(name, value):
        path = work / (name+".json")
        path.write_text(json.dumps(value),encoding="utf-8")
        return path

    def read(name, *args):
        return json.loads(run(name,*args))

    def dispatch(op, **kwargs):
        return run("dispatch","one",op,**kwargs)

    def do(*rows, **kwargs):
        return run("batch","one",write("batch",list(rows)),**kwargs)

    fetch = {"event":"fetch","input":{"path":"a.txt"}}
    other = {"event":"fetch","input":{"path":"b.txt"}}
    tick = {"event":"tick","input":1}
    config = write("grant",{"root":str(root),"files":["a.txt"],"maxBytes":64})
    run("init",write("app",model()))
    run("deploy","auth-check")
    run("start","one","R1")
    check(read("grants","R1")==[], "initial authority is not empty")
    run("grant","R1","undeclared",config,code=1)
    do(tick,fetch,code=1)
    check(read("journal","one")==[] and read("state","one")==0, "denied batch partially committed")
    run("grant","R1","docs",config)
    rights = read("grants","R1")
    check(len(rights)==1 and rights[0]["generation"]==1 and rights[0]["operation"]=="read",
          "bad issuance")
    check("private-physical-root" not in json.dumps(rights), "private path leaked")
    run("grant","R1","docs",config,code=1)
    do(tick,other,code=1)
    check(read("journal","one")==[] and read("state","one")==0, "scope failure partially committed")
    cb = {"operation":"a"*64,"request":{"path":"a.txt"},"result":{"content":"fake","size":4,"code":"ok"},
          "status":"success"}
    do(tick,{"event":"got","input":cb},code=1)
    check(read("journal","one")==[], "forged callback changed run")
    print("PASS empty permissions, undeclared capability, scope denial, atomic batches and reserved callback")

    do(fetch)
    old = read("ops","one")[0]["id"]
    run("revoke","R1","docs")
    dispatch(old,code=1)
    check(read("grants","R1")==[] and read("ops","one")[0]["attempts"]==0, "revoke changed pending intent")
    run("grant","R1","docs",config)
    dispatch(old,code=1)
    check("match " in run("replay","one"), "historical generation did not replay")
    print("PASS regrant does not restore dispatch authority on old obligations")

    do(fetch)
    sent = next(i["id"] for i in read("ops","one") if i["position"]==2)
    dispatch(sent,code=83,override={"AURA_EFFECT_CRASH":"sent"})
    do(tick,code=1)
    run("revoke","R1","docs")
    uncertain = next(i for i in read("ops","one") if i["id"]==sent)
    check(uncertain["status"]=="unknown" and uncertain["outcome"]["code"]=="unknown",
          "revocation did not recover a sent operation")
    do(tick)
    run("reconcile","one",sent,code=1)
    print("PASS revoke closes interrupted dispatch locally, records unknown and releases unrelated inputs")

    run("grant","R1","docs",config)
    before = len(read("ops","one"))
    do(fetch)
    all_ops = read("ops","one")
    check(len(all_ops)==before+1,"new generation failed")
    fresh = next(i for i in all_ops if i["authority"]["generation"]==3)
    result = json.loads(dispatch(fresh["id"]))
    check(result["status"]=="success" and result["outcome"]["content"]=="first", "failed file read")
    source.unlink()
    run("revoke","R1","docs")
    root.rmdir()
    check("match " in run("replay","one"), "replay required a live grant/root/file")
    print("PASS replay of completed and uncertain file operations after revocation and root deletion")

    # Publish the same model under another name. Independent revision authority
    # is required even if the accepted canonical bytes are identical.
    root.mkdir()
    source.write_bytes(b"second")
    run("grant","R1","docs",config)
    run("session","copy","client","check identical model")
    server = subprocess.Popen([exe,project,"ai-serve","copy"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, encoding="utf-8", env=env)
    try:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(server.stdout.readline().strip()),daemon=True).start()
        endpoint = ready.get(timeout=10).removeprefix("endpoint=")
        def ai(request):
            proc = subprocess.run([exe,"--ai",endpoint,request],env=env,capture_output=True,
                                  encoding="utf-8",timeout=12)
            check(proc.returncode==0,proc.stderr)
            return proc.stdout.strip()
        check("private-physical-root" not in ai("ACCESS") and "docs" in ai("ACCESS"), "AI scope disclosure")
        for request in ["GRANT docs {}","REVOKE docs","DISPATCH one"]:
            check(ai(request).startswith("DENIED"),"AI acquired owner authority")
        verified = re.search(r"READY candidate=([0-9a-f]{64})$",ai("CHECK"))
        check(verified,"source revision did not validate")
    finally:
        server.kill()
        server.communicate(timeout=8)
    run("admit","copy",verified[1],"R2")
    run("start","two","R2")
    check(read("grants","R2")==[] and read("grants","R1")[0]["generation"]==4, "revision inherited grant")
    run("batch","two",write("next",[fetch]),code=1)
    print("PASS same-content R2 does not inherit R1 grant; AI can inspect scope but cannot issue authority")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="aura18-authority-") as name:
        exercise(Path(sys.argv[1]).resolve(strict=True),Path(name))
