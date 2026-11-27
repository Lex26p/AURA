"""Shared native test harness for the V2.2 owner CLI and JSON broker."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
ENV = {k:v for k,v in os.environ.items() if k not in ("AURA_CRASH","AURA_EFFECT_CRASH")}


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def arguments(description):
    cli=argparse.ArgumentParser(description=description)
    cli.add_argument("exe",type=Path)
    for name in ("db","file","crash","timeout","isolation"):
        cli.add_argument(name,type=Path,nargs="?")
    cli.add_argument("--report",type=Path)
    cli.add_argument("--image",type=Path)
    a=cli.parse_args()
    a.exe=a.exe.resolve(strict=True)
    ext=a.exe.suffix
    for key,dirname,stem in (("db","adapters","aura-record-db"),("file","adapters","aura-file-reader"),
                            ("crash","fixtures","aura-db-crash"),("timeout","fixtures","aura-db-timeout"),
                            ("isolation","fixtures","aura-isolation-check")):
        setattr(a,key,(getattr(a,key) or a.exe.parent/dirname/(stem+ext)).resolve(strict=True))
    return a


def save(path, obj):
    path.write_text(json.dumps(obj,ensure_ascii=True),encoding="utf-8")
    return path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native(exe,*args,code=0):
    proc=subprocess.run([exe,*args],env=ENV,capture_output=True,encoding="utf-8",timeout=35)
    require(proc.returncode==code,f"{args[1:]} exited {proc.returncode}: {proc.stdout} {proc.stderr}")
    return (proc.stdout+proc.stderr).rstrip("\n")


class Project:
    def __init__(self,exe,work):
        self.exe=exe
        self.work=work
        self.path=work/"project"
        work.mkdir(parents=True,exist_ok=True)

    def run(self,*args,code=0):
        return native(self.exe,self.path,*args,code=code)

    def data(self,*args):
        return json.loads(self.run(*args))

    def register(self,worker,manifest,timeout=3000,**kwargs):
        install={"executable":str(worker),"sha256":sha(worker),"timeoutMs":timeout}
        return self.run("register",manifest,save(self.work/"install.json",install),**kwargs)

    def grant(self,alias,resource,write=False,limit=4096,**kwargs):
        cfg={"resource":str(resource.resolve()),"allowWrite":write,"maxBytes":limit}
        return self.run("grant","R1",alias,save(self.work/"grant.json",cfg),**kwargs)

    def send(self,event,value,**kwargs):
        batch=save(self.work/"events.json",[{"event":event,"input":value}])
        return self.run("batch","day",batch,**kwargs)

    def create(self,event,value):
        before={x["id"] for x in self.data("ops","day")}
        require("status=ok" in self.send(event,value),"logical event failed: "+event)
        ops=[x for x in self.data("ops","day") if x["id"] not in before]
        require(len(ops)==1 and ops[0]["status"]=="prepared","expected a durable prepared intent")
        return ops[0]["id"]

    def dispatch(self,event,value):
        return self.data("dispatch","day",self.create(event,value))

    @contextmanager
    def broker(self,sid):
        p=subprocess.Popen([self.exe,self.path,"ai-serve",sid],env=ENV,stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,encoding="utf-8")
        try:
            ready=queue.Queue()
            threading.Thread(target=lambda:ready.put(p.stdout.readline().strip()),daemon=True).start()
            hello=re.fullmatch(r"endpoint=(ad22-[a-f0-9]{64})",ready.get(timeout=15))
            require(hello,"broker did not start")
            yield lambda req:native(self.exe,"--ai",hello.group(1),req)
        finally:
            p.kill()
            p.communicate(timeout=10)
