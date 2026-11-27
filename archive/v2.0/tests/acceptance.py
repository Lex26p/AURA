"""Fourteen-requirement acceptance: independent installations, lifecycle and offline replay."""
import json
from pathlib import Path
import shutil
import tempfile
import time
from stand import ROOT, Project, arguments, require, save, sha

DB=ROOT/"demo/db-manifest.json"
FILE=ROOT/"demo/file-manifest.json"
MODEL=ROOT/"demo/archive.json"


def open_project(exe,work,db,file,deadline=4000):
    p=Project(exe,work)
    p.run("new")
    p.register(file,FILE)
    p.register(db,DB,deadline)
    p.run("init",MODEL)
    p.run("deploy","archive-desk")
    p.run("start","day","R1")
    return p


def resource_files(work):
    database=work/"records.bin"
    database.touch()
    doc=work/"invoice.txt"
    doc.write_bytes("invoice α\n".encode())
    return doc,database


def grant_all(p,doc,db):
    p.grant("source",doc)
    for alias in ("writer","lookup","size","reader"):
        p.grant(alias,db,write=(alias=="writer"))


def expect(op,status,**result):
    require(op["status"]==status and op["outcome"]==result,f"unexpected outcome: {op}")


def normal(a,work,image):
    local=work/"installed"
    local.mkdir(parents=True)
    # Dedicated copies may be taken offline without touching the installed release.
    dbexe=local/a.db.name
    fileexe=local/a.file.name
    shutil.copy2(a.db,dbexe)
    shutil.copy2(a.file,fileexe)
    p=Project(a.exe,work)
    p.run("new")
    require(p.data("catalog")=={},"new registry not empty")
    before=sha(a.exe)
    p.register(fileexe,FILE)
    require(set(p.data("catalog"))=={"file-v1"},"unexpected initial catalog")
    cfg=save(work/"bad.json",{"executable":str(dbexe),"timeoutMs":4000,"sha256":"0"*64})
    p.run("register",DB,cfg,code=1)
    wrong_manifest=json.loads(DB.read_bytes())
    wrong_manifest["adapter"]="unadvertised-db"
    mismatch=p.register(dbexe,save(work/"different-manifest.json",wrong_manifest),code=1)
    require("declaration differs" in mismatch,"handshake mismatch was not diagnosed")
    require(set(p.data("catalog"))=={"file-v1"},"rejected registration changed catalog")
    p.register(dbexe,DB)
    require(sha(a.exe)==before,"core executable changed")
    catalog=p.data("catalog")
    require(catalog=={"record-db-v1":json.loads(DB.read_bytes()),"file-v1":json.loads(FILE.read_bytes())},
            "incorrect discovered descriptors")
    require(set(catalog["record-db-v1"]["operations"])=={"list","get","count","add"},"database discovery")
    print("PASS 01 installed a new worker into a running-format project; unchanged core SHA-256 "+before)
    print("PASS 02 identity pin and advertised descriptor checked before registration")
    print("PASS 03 exact supported operations, schemas, budgets and retry rules discovered")
    forged=json.loads(MODEL.read_bytes())
    forged["capabilities"]["writer"]["operation"]="erase"
    require("FAIL" in p.run("verify",save(work/"undeclared.json",forged),code=2),"unknown operation accepted")
    print("PASS 05 undeclared operation rejected by independent Validation")
    p.run("init",MODEL)
    p.run("deploy","archive-desk")
    p.run("start","day","R1")
    doc,db=resource_files(work)
    state_before=p.data("state","day")
    p.send("pull",{},code=1)
    require(p.data("state","day")==state_before and not p.data("ops","day"),"missing grant changed state")
    p.grant("writer",db,write=False,code=1)
    grant_all(p,doc,db)
    require(len(p.data("grants","R1"))==5,"missing grants")
    print("PASS 06 no action without a grant; read-only resource cannot grant add")
    text=doc.read_bytes().decode("utf-8")
    require("reject:no-document" in p.send("save","A"),"saved before loading text")
    expect(p.dispatch("pull",{}),"success",code="ok",content=text,size=len(text.encode()))
    first=p.create("save","A")
    expect(p.data("dispatch","day",first),"success",code="ok",key="A")
    expect(p.data("dispatch","day",first),"success",code="ok",key="A")
    expect(p.dispatch("find","A"),"success",code="ok",key="A",value=text)
    expect(p.dispatch("count",{}),"success",code="ok",count=1)
    expect(p.dispatch("browse",{}),"success",code="ok",keys=["A"],values=[text])
    expect(p.dispatch("find","missing"),"refused",code="not-found",key="",value="")
    require(p.data("state","day")["keys"]==["A"],"failed to deliver read results")
    print("PASS 04 granted add, lookup, list, count and recorded file content")
    pending=p.create("save","B")
    p.run("revoke","R1","writer")
    p.run("dispatch","day",pending,code=1)
    p.grant("writer",db,write=True)
    p.run("dispatch","day",pending,code=1)
    expect(p.dispatch("count",{}),"success",code="ok",count=1)
    print("PASS 07 revoked grant and new generation both block the stale prepared action")
    # Invalid replacement is an owner mistake simulated only with disposable install copies.
    fileexe.unlink()
    shutil.copy2(dbexe,fileexe)
    wrong=p.dispatch("pull",{})
    require(wrong["status"]=="unknown","replacement ran under old identity")
    fileexe.unlink()
    dbexe.unlink()
    old=p.data("state","day")
    journal=p.data("journal","day")
    operations=p.data("ops","day")
    db.unlink()
    doc.unlink()
    replay=p.run("replay","day")
    require("match run=day" in replay and p.data("state","day")==old,"offline replay mismatch")
    require(any(r.get("outcome",{}).get("content")==text for r in journal),"file bytes missing in journal")
    public=work/"diagnostic"
    p.run("export-offline",public)
    from stand import native
    require(native(a.exe,public,"replay","day")==replay,"exported replay differs")
    require(native(a.exe,public,"grants","R1")=="[]","offline copy retained live authority")
    native(a.exe,public,"dispatch","day",first,code=1)
    if image:
        shutil.copyfile(public/"project.aura",image)
    print("PASS 12 offline replay with both worker images, input document and database removed")
    return {"state":old,"journal":journal,"operations":operations,"replay":replay}


def interrupted(a,tmp,worker,label):
    p=open_project(a.exe,tmp,worker,a.file,2200)
    doc,db=resource_files(tmp)
    grant_all(p,doc,db)
    p.dispatch("pull",{})
    op=p.create("save","durable")
    start=time.monotonic()
    actual=p.data("dispatch","day",op)
    elapsed=time.monotonic()-start
    require(actual["status"]=="unknown" and actual["attempts"]==1 and elapsed<15,
            f"{label} not bounded or not unknown after {elapsed:.3f}s: {actual}")
    refused=p.run("dispatch","day",op,code=1)
    require("unsafe external retry" in refused,"write was retried from unknown")
    recovered=p.data("reconcile","day",op)
    expect(recovered,"success",code="ok",key="durable")
    require(recovered["attempts"]==1,"query repeated add")
    expect(p.dispatch("count",{}),"success",code="ok",count=1)
    observed=[r for r in p.data("journal","day") if r["kind"]=="observation" and r["operation"]==op]
    require([(r["source"],r["status"]) for r in observed]==[("submit","unknown"),("query","success")],
            "uncertainty and resolution not retained")
    if label=="crash":
        from replay_integrity import check_replay_status
        check_replay_status(p)
    if label=="timeout":
        require(elapsed>=1.6,"test worker did not wait for deadline")
    print(f"PASS {'08' if label=='timeout' else '09'} {label} after commit: {elapsed:.3f}s, unknown, no held worker lock")
    print(f"PASS 10/11 {label}: new authenticated process recovered same ID, one durable record")
    return {"replay":p.run("replay","day"),"operations":p.data("ops","day"),"journal":p.data("journal","day")}


def isolation(a,tmp):
    manifest=ROOT/"tests/isolation-manifest.json"
    spec=json.loads(manifest.read_bytes())
    model={"format":"AURA20","types":{"Empty":{},"Result":spec["operations"]["inspect"]["resultFields"],
           "Notice":{"operation":"Text","request":"Empty","result":"Result","status":"Text"}},
           "stateType":"Bool","initial":False,"functions":{},
           "capabilities":{"observer":{"adapter":spec["adapter"],"operation":"inspect","request":"Empty","result":"Result",
                                       "resultEvent":"observed","limits":{"maxBytes":1024}}},
           "events":{"inspect":{"input":"Empty","result":"Bool","capability":"observer","next":["var","state"],
                                 "out":["lit","Bool",True],"intents":["list","Empty",["var","input"]]},
                     "observed":{"input":"Notice","result":"Bool","next":["get",["get",["var","input"],"result"],"restricted"],
                                 "out":["lit","Bool",True]}},
           "contract":{"properties":[],"cases":[{"name":"inspection","steps":[{"event":"inspect","input":{},"expect":True,
                                                                              "intents":[{}]}]}]}}
    p=Project(a.exe,tmp)
    p.run("new")
    p.register(a.isolation,manifest)
    p.run("init",save(tmp/"probe.json",model))
    p.run("deploy","restricted")
    p.run("start","day","R1")
    harmless=tmp/"empty"
    harmless.touch()
    p.grant("observer",harmless,limit=1024)
    expect(p.dispatch("inspect",{}),"success",code="ok",restricted=True,contained=True)
    print("PASS child observed both OS isolation controls in its own process")


if __name__=="__main__":
    a=arguments(__doc__)
    with tempfile.TemporaryDirectory(prefix="aura19-accept-") as tmp:
        base=Path(tmp)
        result={"normal":normal(a,base/"normal",a.image)}
        for label,worker in (("crash",a.crash),("timeout",a.timeout)):
            result[label]=interrupted(a,base/label,worker,label)
        isolation(a,base/"isolation")
        wire=(json.dumps(result,ensure_ascii=False,separators=(",",":"),sort_keys=True)+"\n").encode()
        if a.report:
            a.report.write_bytes(wire)
        print(f"logical-bytes={len(wire)} sha256="+__import__("hashlib").sha256(wire).hexdigest())
