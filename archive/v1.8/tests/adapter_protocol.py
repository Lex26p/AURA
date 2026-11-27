"""Verify native payment authentication, repeat policy and the portable file namespace."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "demo"))
from payment_service import Server, Handler, PROTOCOL, initialize, stats, read_frame, send_frame, write_grant


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def signature(secret, *parts):
    fields = (str(x).encode("utf-8") for x in parts)
    msg = b"".join(str(len(x)).encode("ascii") + b":" + x for x in fields)
    return hmac.new(secret.encode("ascii"), msg, hashlib.sha256).hexdigest()


def transaction(server, config, key, verb, op, order, amount, proper=True):
    nonce = secrets.token_hex(32)
    hello = {"protocol": PROTOCOL, "service": config["service"], "policy": config["policy"],
             "nonce":nonce, "verb":"hello"}
    with socket.create_connection(server.server_address, timeout=4) as sock, sock.makefile("rwb") as io:
        send_frame(io, hello)
        ready = read_frame(io)
        base = [PROTOCOL, config["service"], config["policy"], nonce, ready["challenge"]]
        require(hmac.compare_digest(ready["mac"], signature(key, "ready", *base)), "server proof")
        fields = base + [verb, op, order, amount]
        req = {**hello, "verb":verb, "operation":op, "challenge":ready["challenge"],
               "charge":{"order":order, "amount":amount}, "mac":signature(key,"request",*fields)}
        if not proper:
            req["mac"] = "0"*64
        send_frame(io, req)
        if not proper:
            require(io.read(1) == b"", "unauthenticated action accepted")
            return
        result = read_frame(io)
        require(hmac.compare_digest(result["proof"],signature(key,"reply",*fields,result["status"],result["receipt"])),
                "authenticated reply")
        return result["status"], result["receipt"]


def model():
    state, arg = ["var","state"], ["var","input"]
    return {"format":"AURA18","types":{
        "Charge":{"order":"Text","amount":"Int"}, "Receipt":{"receipt":"Text","code":"Text"},
        "Outcome":{"operation":"Text","request":"Charge","result":"Receipt","status":"Text"}},
        "initial":0,"stateType":"Int","functions":{},
        "capabilities":{"bill":{"adapter":"payment-v1","operation":"charge","request":"Charge",
            "result":"Receipt","resultEvent":"result","limits":{"maxAmount":100}}},
        "events":{"order":{"input":"Charge","result":"Int","next":state,"out":state,"capability":"bill",
                          "intents":["list","Charge",arg]},
                  "result":{"input":"Outcome","result":"Text","next":state,"out":["get",arg,"status"]}},
        "contract":{"properties":[],"cases":[{"name":"charge","steps":[{"event":"order",
            "input":{"order":"one","amount":5},"expect":0,"intents":[{"order":"one","amount":5}]}]}]}}


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def native_attempt(exe, root, config, policy):
    root.mkdir()
    p = root/"project"
    def call(*args, code=0):
        proc = subprocess.run([exe,p,*args],capture_output=True,encoding="utf-8",timeout=18)
        require(proc.returncode == code, f"{args[0]} exit={proc.returncode}: {proc.stderr}")
        return proc.stdout.strip()
    call("init",save(root/"model.json",model()))
    call("deploy",root.name)
    call("grant","R1","bill",save(root/"grant.json",config))
    call("start","r","R1")
    call("step","r","1","order",save(root/"charge.json",{"order":"test","amount":20}))
    op = json.loads(call("ops","r"))[0]["id"]
    result = json.loads(call("dispatch","r",op))
    require(key_material(config).encode() not in (p/"project.aura").read_bytes(),"credential persisted")
    if policy == "manual" and result["status"] == "unknown":
        call("dispatch","r",op,code=1)
        require(json.loads(call("reconcile","r",op))["status"]=="success","read-only recovery")
    return result["status"]


def key_material(config):
    return Path(config["keyFile"]).read_text("ascii").strip()


def exercise(exe, root):
    db = root/"ledger.sqlite"
    identity = initialize(db, "protocol", "manual")
    with Server(("127.0.0.1",0),Handler) as server:
        server.path, server.identity, server.policy = db, identity, "manual"
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            output = root/"grant.json"
            write_grant(db, server.server_address[1],100,output)
            cfg = json.loads(output.read_bytes())
            key = key_material(cfg)
            op = "f"*64
            order = "\u9879-/\"\n"
            transaction(server,cfg,key,"charge",op,order,10,proper=False)
            require(stats(db)["charges"]==0, "unauthenticated request altered counters")
            status, receipt = transaction(server,cfg,key,"charge",op,order,10)
            require(status=="success" and receipt,"authenticated action")
            require(transaction(server,cfg,key,"query",op,order,10)==(status,receipt),"status query")
            require(transaction(server,cfg,key,"charge",op,order,12)[0]=="conflict","different parameters")
            print("PASS two nonces, client and server proofs, authenticated result and parameter conflict")
            from payment_service import owner_control
            owner_control(db,"drop-after")
            before=stats(db)
            require(native_attempt(exe,root/"manual",cfg,"manual")=="unknown","lost reply")
            after=stats(db)
            require(after["debits"]==before["debits"]+1 and after["charges"]==before["charges"]+1 and
                    after["queries"]==before["queries"]+1,"manual repeat reached provider")
            print("PASS native manual uncertainty blocks dispatch and resolves only by authenticated query")
        finally:
            server.shutdown()
            worker.join(timeout=4)
    # A peer at the configured port can repeat every public identity field. It must
    # authenticate before the native adapter releases even the order and amount.
    with socket.socket() as stub:
        stub.bind(("127.0.0.1",0))
        stub.listen(1)
        stub.settimeout(8)
        observed = []
        def reply():
            conn, _ = stub.accept()
            with conn, conn.makefile("rwb") as io:
                hello = read_frame(io)
                send_frame(io,{**hello,"verb":"ready","challenge":"a"*64,"mac":"0"*64})
                observed.append(io.read(1))
        listener = threading.Thread(target=reply,daemon=True)
        listener.start()
        fake = {**cfg,"port":stub.getsockname()[1]}
        require(native_attempt(exe,root/"peer",fake,"idempotent")=="unknown","false provider identity")
        listener.join(timeout=5)
        require(observed==[b""],"request disclosed to unverified peer")
        print("PASS echoed ledger identity without its key receives no application payload")



def file_objects(exe, root):
    from authority import model as file_model
    folder, project = root/"physical", root/"files-project"
    folder.mkdir()
    outside = root/"fixture.txt"
    outside.write_bytes(b"outside")
    (folder/"exact.txt").write_bytes(b"within")
    (folder/"subdir").mkdir()
    os.link(outside,folder/"linked.txt")
    names = ["exact.txt","Exact.txt","subdir","linked.txt"]
    try:
        os.symlink(outside,folder/"redirect.txt")
    except OSError:
        # Windows may require Developer Mode or an explicit symbolic-link privilege.
        print("SKIP OS does not permit this process to create a symlink fixture")
    else:
        names.append("redirect.txt")
    if os.name == "nt":
        # mklink's operands are fixed fixture names. Its /J option creates an NTFS reparse point.
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "alias", "subdir"], cwd=folder,
                       check=True, timeout=5, capture_output=True)
        names.append("alias")
    if hasattr(os,"mkfifo"):
        os.mkfifo(folder/"pipe")
        names.append("pipe")
    def call(*args):
        p = subprocess.run([exe,project,*args],capture_output=True,encoding="utf-8",timeout=6)
        require(p.returncode==0,f"{args[0]}: {p.stderr}")
        return p.stdout
    call("init",save(root/"fmodel.json",file_model()))
    call("deploy","objects")
    call("start","r","R1")
    call("grant","R1","docs",save(root/"fconfig.json",{"root":str(folder),"files":names,"maxBytes":32}))
    for leaf in names:
        call("batch","r",save(root/"position.json",[{"event":"fetch","input":{"path":leaf}}]))
        op = max(json.loads(call("ops","r")),key=lambda op:op["position"])
        result = json.loads(call("dispatch","r",op["id"]))
        if leaf=="exact.txt":
            require(result["outcome"]["content"]=="within","exact file")
        else:
            require(result["status"]=="refused" and result["outcome"]["content"]==""
                    and result["outcome"]["code"] in ("denied","not-found"),"unsupported file was exposed: "+leaf)
    if os.name == "nt":
        # Validate the grant-time walk independently of the leaf-directory refusal above.
        grant = save(root/"junction.json",{"root":str(folder/"alias"),"files":["a.txt"],"maxBytes":32})
        call("revoke","R1","docs")
        proc = subprocess.run([exe,project,"grant","R1","docs",grant],capture_output=True,
                              encoding="utf-8",timeout=6)
        require(proc.returncode==1 and "reparse" in proc.stderr,"root junction accepted")
        print("PASS NTFS junction rejected as a root and a file target")
    print("PASS exact case, directory and multiply-linked object refusals, available special-file fixtures")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="aura18-adapters-") as tmp:
        binary = Path(sys.argv[1]).resolve(strict=True)
        exercise(binary,Path(tmp))
        file_objects(binary,Path(tmp))
