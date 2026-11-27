"""Acceptance through native AURA data commands, including separate processes and recovery."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo" / "projects"


def req(condition, detail):
    if not condition:
        raise AssertionError(detail)


def argfile(path, payload):
    path.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    return path


def fixture(name):
    return json.loads((DEMO / (name + ".json")).read_text(encoding="utf-8"))


class Api:
    def __init__(self, exe, work):
        self.exe = exe
        self.work = work
        self.project = work / "project"
        self.env = {k:v for k,v in os.environ.items() if k not in {"AURA_DATA_CRASH","AURA_EFFECT_CRASH","AURA_CRASH"}}

    def invoke(self, *args, env=None):
        return subprocess.run([str(self.exe), str(self.project), *map(str,args)], env=self.env if env is None else env,
                              encoding="utf-8", capture_output=True, timeout=90)

    def run(self, *args, ok=True):
        p = self.invoke(*args)
        req((p.returncode == 0) == ok, (args, p.returncode, p.stdout, p.stderr))
        return (p.stdout + p.stderr).strip()

    def data(self, *args):
        return json.loads(self.run(*args))

    def call(self, command, payload, ok=True):
        path = argfile(self.work / "input.json", payload)
        if ok:
            return self.data(command, path)
        return self.run(command, path, ok=False)

    def info(self):
        return self.data("d-info")

    def byid(self, entity, key):
        rows = self.call("d-query", {"from":entity, "where":["eq","id",key]})["rows"]
        return rows[0] if rows else None

    def tx(self, label, actions, ok=True):
        return self.call("d-tx", {"id":label,"base":self.info()["sequence"],"actions":actions},ok)


def create(entity, key, fields):
    op = {"op":"create","entity":entity,"values":fields}
    if key is not None:
        op["id"] = key
    return op


def update(entity, row, **fields):
    return {"op":"update","entity":entity,"id":row["id"],"expect":row["rev"],"values":fields}


def delete(entity, row):
    return {"op":"delete","entity":entity,"id":row["id"],"expect":row["rev"]}


def titles(result):
    return [r["id"] for r in result["rows"]]


def demo(api):
    api.run("new")
    result = api.data("d-init", DEMO / "schema.json")
    assert result["sequence"] == 1
    for name in ("01-team","02-schedule","03-work"):
        api.data("d-tx", DEMO / (name + ".json"))
    api.run("init", DEMO / "application.json")
    atlas=api.data("d-call","R1","projectTasks",DEMO/"project-input.json","query")
    req(set(titles(atlas))=={"t-read","t-index","t-test"},atlas)
    invited=api.data("d-call","R1","inviteMember",DEMO/"invite-input.json","tx")
    req(invited["sequence"]==5 and api.byid("Users","u-chen")["email"]=="chen@example.test",invited)
    req(api.data("d-call","R1","inviteMember",DEMO/"invite-input.json","tx")==invited,"typed d-call replay")
    byid = api.byid("Users","u-ada")
    req(byid["name"]=="Ada" and byid["status"]=="active", byid)
    forward = api.call("d-query", {"from":"TaskRelations","where":["eq","source","t-read"],
                          "select":["id","target.title"],"order":[["id","asc"]]})
    req([x["target.title"] for x in forward["rows"]] == ["Index model","Verify model"], forward)
    comments = api.call("d-query",{"from":"Comments","where":["eq","task","t-read"],"select":["text","author.name"]})
    req(comments["rows"] == [{"text":"Record identity checked.","author.name":"Ada"}], comments)
    assigned = api.call("d-query",fixture("assigned"))
    req(assigned["rows"]==[{"id":"t-read","title":"Read model","assignee.name":"Ada","project.title":"Atlas"}], assigned)
    search = api.call("d-query",fixture("search"))
    req(titles(search)==["t-read","t-index","t-test"], search)
    groups = api.call("d-query",fixture("bystatus"))
    req({r["status"]:(r["count"],r["sum.priority"]) for r in groups["rows"]}==
        {"doing":(1,2),"todo":(1,3),"done":(1,2)}, groups)
    # Equal due dates fall back to stable task identity.
    q=fixture("backlog")
    first = api.call("d-query",dict(q,limit=2))
    second = api.call("d-query",dict(q,limit=2,offset=first["nextOffset"],snapshot=first["snapshot"]))
    req(titles(first)+titles(second)==["t-read","t-index","t-test"],(first,second))
    indexed = api.call("d-query",{"from":"Users","where":["eq","email","ada@example.test"],"select":["id"]})
    req(indexed["plan"]=="index:email" and indexed["examined"]==1 and titles(indexed)==["u-ada"],indexed)
    print("PASS 01 04 05 06 all five entities, related reads, compound filters, stable pagination, group/sum and indexed lookup")
    return {"assigned":assigned,"search":search,"groups":groups,"pagination":[first,second],"index":indexed}


def atomicity(api):
    current=api.info()["sequence"]
    contract={"id":"tracker-invariants","base":current,
              "requires":[{"entity":"Users","field":"email","type":"Text","required":True,"unique":True}],
              "forbid":[{"from":"Tasks","where":["lt","priority",0]}]}
    api.call("d-contract",contract)
    invalid=update("Tasks",api.byid("Tasks","t-test"),priority=-1)
    req("forbidden rows" in api.tx("invalid-priority",[invalid],ok=False),"owner data invariant was bypassed")
    incompatible=deepcopy(fixture("schema")); incompatible["version"]=2
    incompatible["entities"]["Users"]["fields"]["email"]["unique"]=False
    rejected=api.call("d-migrate",{"id":"drop-identity","base":api.info()["sequence"],"schema":incompatible,"transforms":[]},ok=False)
    req("uniqueness changed" in rejected,"migration bypassed the owner's schema contract")
    original=api.byid("Users","u-ada")
    before=api.info()["sequence"]
    new_boris=update("Users",api.byid("Users","u-boris"),email="new@example.test")
    collision=update("Users",original,email="new@example.test")
    api.tx("duplicate-email",[new_boris,collision],ok=False)
    req(api.info()["sequence"]==before and api.byid("Users","u-boris")["email"]=="boris@example.test",
        "duplicate partially committed")
    api.tx("dangling",[create("Comments","bad",{"task":"no-task","author":"u-ada","text":"x","created":"time"})],ok=False)
    api.tx("delete-owner",[delete("Users",original)],ok=False)
    api.tx("bad-type",[update("Users",original,name=35)],ok=False)
    api.tx("bad-enum",[update("Users",original,status="missing")],ok=False)
    api.tx("missing-name",[create("Users","new",{"email":"new@example.test"})],ok=False)
    req(api.info()["sequence"]==before and api.byid("Users","u-ada")==original,"invalid constraints changed state")
    generated = api.tx("auto-id",[create("Users",None,{"name":"Temp","email":"temp@example.test"})])["generated"]
    req(len(generated)==1,generated)
    temp=api.byid("Users",generated[0])
    api.tx("delete-temp",[delete("Users",temp)])
    req(api.byid("Users",generated[0]) is None,generated)
    # Cascaded dependents disappear; separate edge with different endpoints stays.
    api.tx("archive-read",[delete("Tasks",api.byid("Tasks","t-read"))])
    req(api.byid("TaskRelations","r-read-index") is None and api.byid("Comments","c-check") is None and
        api.byid("TaskRelations","r-index-test") is not None, "cascade mismatch")
    # Recheck application-level unique composite on a second edge.
    edge=api.byid("TaskRelations","r-index-test")
    api.tx("duplicate-edge",[create("TaskRelations","r-another",{k:edge[k] for k in ("source","target","kind")})],ok=False)
    print("PASS 02 07 08 09 10 atomic multi-row commit/rollback, uniqueness, typed references, restrict and cascade deletion")
    return {"generated":generated,"countAfterCascade":api.call("d-query",{"from":"TaskRelations"})["total"]}


def concurrency(api):
    row=api.byid("Tasks","t-index")
    base=api.info()["sequence"]
    query=api.call("d-query",{"from":"Tasks","limit":1})
    # Both processes publish the same data value so either winner produces the same final row.
    # Different request IDs still require one conflict and deterministic retry semantics.
    payloads=[{"id":f"writer-{n}","base":base,"actions":[update("Tasks",row,status="done")]} for n in (1,2)]
    # Use identical transaction IDs in the parity report only after comparing individual results.
    paths=[argfile(api.work/f"writer-{i}.json",v) for i,v in enumerate(payloads)]
    barrier=threading.Barrier(2)
    def compete(p):
        barrier.wait(timeout=10)
        return api.invoke("d-tx",p)
    with ThreadPoolExecutor(2) as pool:
        results=list(pool.map(compete,paths))
    winners=[i for i,p in enumerate(results) if p.returncode==0]
    req(len(winners)==1, [(p.returncode,p.stdout,p.stderr) for p in results])
    loser=results[1-winners[0]]
    req("stale base" in loser.stdout+loser.stderr,("writer failed for an unrelated reason",loser.stderr))
    index=winners[0]
    receipt=json.loads(results[index].stdout)
    req(api.call("d-tx",payloads[index])==receipt, "duplicate did not return original receipt")
    losing=deepcopy(payloads[1-index]); losing["base"]=api.info()["sequence"]
    req("record revision conflict" in api.call("d-tx",losing,ok=False),"stale revision was not diagnosed")
    altered=deepcopy(payloads[index]); altered["actions"][0]["values"]["status"]="todo"
    req("reused" in api.call("d-tx",altered,ok=False),"transaction ID was accepted for a different command")
    req(api.byid("Tasks","t-index")["status"]=="done","lost update")
    fresh=api.byid("Tasks","t-index")
    api.tx("after-conflict",[update("Tasks",fresh,status="doing")])
    api.call("d-query",{"from":"Tasks","limit":1,"offset":1,"snapshot":query["snapshot"]},ok=False)
    print("PASS 11 12 concurrent native writers, rejected stale record, idempotent retry, explicit retry using new revision")
    return {"successCount":len(winners),"conflictCount":len(results)-len(winners),"status":api.byid("Tasks","t-index")["status"]}


def migrations(api):
    base=api.info()["sequence"]
    schema=deepcopy(fixture("schema")); schema["version"]=2
    schema["entities"]["Tasks"]["fields"]["status"]["enum"]=["todo","in-progress","done"]
    schema["entities"]["Tasks"]["fields"].pop("description")
    schema["entities"]["Tasks"]["fields"]["points"]={"type":"Int","default":0}
    schema["entities"]["Profiles"]={"fields":{"person":{"type":"Ref","target":"Users","unique":True},
                                             "handle":{"type":"Text","unique":True}}}
    # Narrowing the enum while an existing row still has 'doing' must fail, leaving old schema operational.
    transforms=[{"op":"drop","entity":"Tasks","field":"description"}]
    mig={"id":"migration","base":base,"schema":schema,"transforms":transforms}
    api.call("d-migrate",mig,ok=False)
    req(api.info()["schema"]["version"]==1 and api.byid("Tasks","t-index")["status"]=="doing","failed migration leaked")
    transforms.append({"op":"map","entity":"Tasks","field":"status","values":{"doing":"in-progress"}})
    crashed=api.invoke("d-migrate",argfile(api.work/"migration.json",mig),env=dict(api.env,AURA_DATA_CRASH="before"))
    req(crashed.returncode==81 and api.info()["schema"]["version"]==1 and api.byid("Tasks","t-index")["status"]=="doing",
        ("migration published partially",crashed.returncode,crashed.stderr))
    api.call("d-migrate",mig)
    req(api.info()["schema"]["version"]==2,api.info())
    existing=api.byid("Tasks","t-index")
    req(existing["status"]=="in-progress" and existing["points"]==0 and "description" not in existing,existing)
    api.tx("first-profile",[create("Profiles","profile-1",{"person":"u-ada","handle":"ada"})])
    api.tx("second-profile",[create("Profiles","profile-2",{"person":"u-ada","handle":"ada2"})],ok=False)
    print("PASS 13 rejected then authorized schema migration, addition of fields/entity, mapped enum and one-to-one relationship")
    return {"schemaVersion":2,"migratedStatus":existing["status"],"points":existing["points"]}


def recovery(api):
    base=api.info()["sequence"]
    row=api.byid("Tasks","t-out")
    tx={"id":"crash","base":base,"actions":[update("Tasks",row,title="After restart"),
        create("Users","new-member",{"name":"New","email":"new@example.test"})]}
    path=argfile(api.work/"crash.json",tx)
    for point,code in (("before",81),("after",82)):
        p=api.invoke("d-tx",path,env=dict(api.env,AURA_DATA_CRASH=point))
        req(p.returncode==code,(point,p.returncode,p.stdout,p.stderr))
        if point=="before":
            req(api.byid("Tasks","t-out")==row and api.byid("Users","new-member") is None and
                api.info()["sequence"]==base,"incomplete commit visible")
    receipt=api.call("d-tx",tx)
    req(receipt["sequence"]==base+1 and api.byid("Tasks","t-out")["title"]=="After restart" and
        api.byid("Users","new-member")["email"]=="new@example.test","ambiguous commit was repeated")
    audit=api.data("d-audit"); replay=api.data("d-replay")
    req(audit["status"]=="consistent" and replay["status"]=="match" and audit["stateHash"]==replay["stateHash"]
        and audit["head"]==replay["head"] and replay["sequence"]==base+1,(audit,replay))
    print("PASS 14 15 process killed before and after commit, restart, duplicate receipt, fresh independent audit and replay")
    # Log head includes the winner's transaction ID. The state projection and all public rows are invariant.
    return {"sequence":replay["sequence"],"stateHash":replay["stateHash"],"records":replay["records"]}


def volume(api):
    batch=[create("Users",f"reader-{n}",{"name":f"Reader {n}","email":f"reader{n}@example.test"}) for n in range(1200)]
    api.tx("bulk",batch)
    saved=api.call("d-query",{"from":"Users","where":["eq","email","reader999@example.test"],"select":["id","name"]})
    req(saved["rows"]==[{"id":"reader-999","name":"Reader 999"}] and saved["examined"]==1,saved)
    count=api.call("d-query",{"from":"Users","limit":1})["total"]
    req(count>=1200,count)
    print("PASS 03 1,200 newly created rows in one transaction and one-candidate indexed lookup")
    return {"rows":count,"lookup":saved["rows"]}


def main():
    cli=argparse.ArgumentParser(description=__doc__); cli.add_argument("exe",type=Path)
    cli.add_argument("--report",type=Path)
    args=cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura24-data-") as directory:
        api=Api(args.exe.resolve(strict=True),Path(directory))
        report={"demo":demo(api),"atomic":atomicity(api),"race":concurrency(api),
                "migration":migrations(api),"recovery":recovery(api),"volume":volume(api)}
    wire=(json.dumps(report,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode()
    if args.report: args.report.write_bytes(wire)
    print(f"data acceptance report: {len(wire)} bytes, SHA-256 {hashlib.sha256(wire).hexdigest()}")


if __name__=="__main__":
    main()
