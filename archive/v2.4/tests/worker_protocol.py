"""Protocol conformance of independently launched workers, using disposable regular files."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = "AURA-ADAPTER/1"
HELLO = {"kind":"hello","protocol":PROTOCOL}
STOP = {"kind":"stop"}
SCOPE = {"maxBytes":65536}


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def frame(value):
    body=json.dumps(value,separators=(",",":"),ensure_ascii=False).encode("utf-8")
    return struct.pack(">I",len(body))+body


def frames(data):
    values=[]
    while data:
        require(len(data)>=4,"truncated header")
        size,=struct.unpack(">I",data[:4])
        require(0<size<=1048576 and len(data)>=4+size,"bad frame length")
        values.append(json.loads(data[4:4+size]))
        data=data[4+size:]
    return values


def transact(exe,manifest,resource=None,operation=None,request=None,opid=None,query=False,exit_code=0,
             wire_override=None):
    cmd=[str(exe),"--probe"]
    sent=[HELLO,STOP]
    kwargs={}
    fd=None
    try:
        if resource is not None:
            write=operation in ("add","charge") and not query
            fd=os.open(resource,(os.O_RDWR if write else os.O_RDONLY)|getattr(os,"O_BINARY",0))
            if os.name=="nt":
                import msvcrt
                handle=msvcrt.get_osfhandle(fd)
                os.set_handle_inheritable(handle,True)
                startup=subprocess.STARTUPINFO()
                startup.lpAttributeList={"handle_list":[handle]}
                kwargs.update(startupinfo=startup,close_fds=True)
            else:
                handle=fd
                kwargs["pass_fds"]=(fd,)
            cmd=[str(exe),"--resource",str(handle)]
            sent.insert(1,{"kind":"query" if query else "call","id":opid or "e"*64,
                           "operation":operation,"request":request,"scope":SCOPE})
        response=subprocess.run(cmd,input=wire_override if wire_override is not None else b"".join(map(frame,sent)),
                                capture_output=True,timeout=8,**kwargs)
    finally:
        if fd is not None:
            os.close(fd)
    require(response.returncode==exit_code,
            f"{exe.name}/{operation}: exit {response.returncode}, expected {exit_code}; {response.stderr!r}")
    messages=frames(response.stdout)
    if wire_override is not None:
        return messages
    require(messages[0]=={"kind":"manifest","protocol":PROTOCOL,"descriptor":manifest},"manifest mismatch")
    if exit_code:
        require(len(messages)==1,"interrupted call unexpectedly completed")
        return
    require(messages[-1]=={"kind":"bye"},"missing shutdown")
    if resource is None:
        require(len(messages)==2,"probe exchanged operation data")
        return
    require(len(messages)==3 and messages[1]["id"]==sent[1]["id"] and
            messages[1]["kind"]=="result","uncorrelated result")
    return messages[1]


def exercise(dbexe,fileexe,crash,early,root):
    dbspec=json.loads((ROOT/"demo/db-manifest.json").read_bytes())
    filespec=json.loads((ROOT/"demo/file-manifest.json").read_bytes())
    transact(dbexe,dbspec)
    transact(fileexe,filespec)
    require(not transact(dbexe,dbspec,exit_code=2,wire_override=frame({**HELLO,"protocol":"other"})),
            "wrong version accepted")
    require(not transact(dbexe,dbspec,exit_code=2,wire_override=struct.pack(">I",1048577)),
            "oversized frame accepted")
    print("PASS direct handshake, exact descriptor, version and framing, graceful shutdown")
    db=root/"records"
    db.touch()
    def op(operation,payload=None,opid="e"*64,query=False,exe=dbexe,exit_code=0):
        return transact(exe,dbspec,db,operation,payload if payload is not None else {},opid,query,exit_code)
    a={"key":"a","value":"первый"}
    b={"key":"b","value":"second"}
    ia,ib,ic="1"*64,"2"*64,"3"*64
    require(op("count")["result"]=={"code":"ok","count":0},"empty database")
    require(op("add",a,ia,True)["status"]=="absent","query should not write")
    first=op("add",a,ia)
    require(first["result"]=={"code":"ok","key":"a"} and first["status"]=="success","add")
    prefix=db.read_bytes()
    require(first==op("add",a,ia)==op("add",a,ia,True),"deduplicated receipt")
    require(op("add",b,ia)["result"]["code"]=="conflict" and
            op("add",b,ia,True)["result"]["code"]=="conflict" and db.read_bytes()==prefix,
            "same ID changed parameters")
    refused=op("add",a,ib)
    require(refused["status"]=="refused" and refused["result"]["code"]=="duplicate"
            and refused==op("add",a,ib,True),"durable duplicate-key refusal")
    require(op("get",{"key":"a"})["result"]=={"code":"ok","key":"a","value":a["value"]},"get")
    require(op("get",{"key":"missing"})["result"]["code"]=="not-found","missing record")
    print("PASS independent process restart, retained grant-scoped receipt, ID conflict and duplicate-key refusal")
    saved=db.read_bytes()
    op("add",b,ic,exe=early,exit_code=86)
    require(db.read_bytes()==saved and op("add",b,ic,True)["status"]=="absent","pre-commit interruption")
    op("add",b,ic,exe=crash,exit_code=86)
    require(op("add",b,ic,True)["status"]=="success" and op("count")["result"]["count"]==2,
            "post-commit interruption or query repeated write")
    require(op("list")["result"]=={"code":"ok","keys":["a","b"],"values":[a["value"],b["value"]]},"list")
    require(op("add",b,ic)["status"]=="success" and op("count")["result"]["count"]==2,"reconnect")
    print("PASS durable before/after crash, lookup of uncertain operation, all four database operations")
    whole=db.read_bytes()
    # Reconstruct an interrupted final confirmation marker in this test's private file.
    db.write_bytes(whole[:-2])
    require(op("count")["result"]["count"]==1 and op("add",b,ic,True)["status"]=="absent",
            "partially written tail was exposed")
    require(op("add",b,ic)["status"]=="success" and db.read_bytes()==whole,"partial tail recovery")
    damaged=bytearray(whole)
    damaged[13]^=1
    db.write_bytes(damaged)
    require(op("count")["result"]["code"]=="corrupt" and op("add",a,"4"*64)["status"]=="unknown"
            and db.read_bytes()==damaged,"invalid committed database accepted")
    print("PASS interrupted tail recovery and refusal to alter inconsistent committed data")
    doc=root/"file"
    content="данные\n"
    doc.write_bytes(content.encode())
    for operation in ("read","stat"):
        result=transact(fileexe,filespec,doc,operation,{})["result"]
        require(result=={"code":"ok","content":content if operation=="read" else "",
                         "size":len(content.encode())},operation)
    doc.write_bytes(b"\xff")
    require(transact(fileexe,filespec,doc,"read",{})["result"]["code"]=="invalid-utf8","file decoding")
    print("PASS second implementation: exact UTF-8 read, metadata and typed refusal")


if __name__=="__main__":
    if len(sys.argv)!=5:
        sys.exit("usage: worker_protocol.py DB FILE POSTCOMMIT_CRASH PRECOMMIT_CRASH")
    exes=[Path(x).resolve(strict=True) for x in sys.argv[1:]]
    with tempfile.TemporaryDirectory(prefix="aura19-worker-") as temp:
        exercise(*exes,Path(temp))
