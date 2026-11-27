"""Native acceptance of owner contracts, scoped read capabilities and AURA data frame publication."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import tempfile

from data_acceptance import Api, argfile, create, req
from data_ai import SESSION, broker

SCHEMA = {"version": 1, "entities": {
    "Teams": {"fields": {"code": {"type": "Text", "unique": True}}},
    "Tickets": {"fields": {"team": {"type": "Ref", "target": "Teams", "onDelete": "cascade"},
                           "status": {"type": "Text", "default": "open"}}}}}
CONTRACT = {"id": "owner-bound", "base": 1,
            "requires": [{"entity": "Teams", "field": "code", "type": "Text", "unique": True}],
            "forbid": [{"from": "Tickets", "where": ["eq", "status", "withdrawn"]}]}


def reject(api, command, doc, reason):
    head = api.data("d-audit")
    msg = api.call(command, doc, ok=False)
    req(reason in msg and api.data("d-audit") == head, (command, msg))


def scoped(api):
    api.run("session", SESSION, "Codex", "Inspect allowed ticket data")
    api.run("d-grant", SESSION, "query", "Tickets")
    api.run("d-grant", SESSION, "propose")
    with broker(api) as ask:
        def send(plan):
            return ask("DATA-QUERY " + json.dumps(plan, separators=(",", ":")))
        public = send({"from":"Tickets", "where":["eq","team","group"], "select":["id"]})
        req(public["total"] == 2, public)
        filter_query = {"from":"Tickets", "where":["eq","team.code","secret"], "select":["id"]}
        for q in (filter_query, {"from":"Tickets", "order":[["team.code","asc"]], "select":["id"]}):
            denied = send(q)
            req(isinstance(denied,str) and "related entity" in denied, denied)
        blocked = ask("DATA-PROPOSE "+json.dumps(dict(CONTRACT,id="forged",base=3,kind="contract")))
        req(isinstance(blocked,str) and "only the owner" in blocked, blocked)
        api.run("d-grant", SESSION, "query", "Teams")
        req(send(filter_query)["total"] == 2, "issuer granted related read")
        api.run("d-revoke", SESSION)
        denied = send(filter_query)
        req(isinstance(denied,str) and "grant" in denied, denied)
    print("PASS issuer boundaries: filter and sort traversal require the target grant; owner contracts protected; revoked read denied")


def snapshot(exe, work, project):
    client = Api(exe,work)
    client.project = project
    return client


def corrupt_images(api, exported):
    for defect in ("truncated", "missing", "rewritten-middle", "rewritten-tip"):
        folder = api.work / defect
        shutil.copytree(exported,folder,ignore=shutil.ignore_patterns("*.lock","*.pending"))
        last = folder / "data-3.frame"
        if defect == "truncated":
            last.write_bytes(last.read_bytes()[:12])
        elif defect == "missing":
            (folder / "data-2.frame").unlink()
        else:
            frame = last if defect == "rewritten-tip" else folder / "data-2.frame"
            edited = json.loads(frame.read_bytes())
            edited["command"]["id"] = "substitute"
            frame.write_bytes(json.dumps(edited,sort_keys=True,separators=(",",":")).encode())
        broken = snapshot(api.exe,api.work,folder)
        result = broken.run("d-replay",ok=False)
        if defect.startswith("rewritten"):
            expected = "checkpoint digest mismatch" if defect=="rewritten-tip" else "broken data commit chain"
            req(expected in result,(defect,result))
        print("PASS replay rejected independent image with " + defect + " frame")


def exercise(exe, work):
    api = Api(exe, work)
    api.run("new")
    api.call("d-init", SCHEMA)
    recorded = api.call("d-contract", CONTRACT)
    req(recorded["sequence"] == 2, recorded)
    seed = {"id":"seed", "base":2, "actions":[create("Teams","group",{"code":"secret"}),
            create("Tickets","first",{"team":"group"}),create("Tickets","next",{"team":"group"})]}
    saved = api.call("d-tx", seed)
    req(api.call("d-contract", CONTRACT) == recorded and api.call("d-tx",seed)==saved,"recorded receipt changed across commits")
    reject(api, "d-contract", dict(CONTRACT,requires=[]), "reused with different content")
    reject(api, "d-tx", {"id":"bad-data","base":3,"actions":[
        create("Teams","uncommitted",{"code":"unused"}),create("Tickets","bad",{"status":"withdrawn","team":"uncommitted"})]},
        "forbidden rows")
    target = deepcopy(SCHEMA)
    target["version"] = 2
    target["entities"]["Teams"]["fields"]["code"]["unique"] = False
    reject(api, "d-migrate", {"id":"weaker","base":3,"schema":target,"transforms":[]}, "uniqueness changed")
    info = api.info()
    req(info["sequence"]==3 and info["schema"]==SCHEMA and info["records"]==3 and
        info["contracts"]==[dict(CONTRACT,kind="contract")], info)
    print("PASS owner contract survives reload: refused transaction and schema change roll back; original receipt returned, reused ID with new payload denied")
    scoped(api)
    prior = api.data("d-replay")
    removal = {"id":"remove","base":3,"actions":[{"op":"delete","entity":"Teams","id":"group","expect":3}]}
    expected = {"Teams":["group"],"Tickets":["first","next"]}
    impact = api.call("d-preview",dict(removal,kind="tx"))
    req(impact["changed"]==3 and set(impact["entities"])==set(expected), impact)
    for entity,ids in expected.items():
        effects = impact["entities"][entity]
        req(effects=={"created":0,"updated":0,"deleted":len(ids),"sample":[{"id":i,"effect":"deleted"} for i in ids]},effects)
    req(prior == api.data("d-replay"),"preview published changes")
    print("PASS cascade preview returned all three affected IDs in two exact entity counts and left the state unchanged")
    orphan = {"id":"abandoned","base":3,"actions":[create("Teams","extra",{"code":"pending"})]}
    p = api.invoke("d-tx",argfile(work/"orphan.json",orphan),env=dict(api.env,AURA_DATA_CRASH="before"))
    tail = api.project / "data-4.frame"
    req(p.returncode==81 and tail.is_file() and json.loads(tail.read_bytes())["command"]["id"]=="abandoned",p.returncode)
    req(api.data("d-replay")==prior and api.byid("Teams","extra") is None,"orphan became visible")
    destination=work/"offline"
    api.run("export-offline",destination)
    offline=snapshot(exe,work,destination)
    req(sorted(p.name for p in destination.glob("data-*.frame"))==[f"data-{n}.frame" for n in range(1,4)],"orphan copied to export")
    req(offline.data("d-replay")==prior and offline.byid("Tickets","first")==api.byid("Tickets","first"),"offline read differs")
    req("offline" in offline.call("d-tx",removal,ok=False),"offline mutation permitted")
    req(offline.data("d-replay")==prior,"offline write changed data")
    print("PASS exported exactly three committed frames, verified offline query/replay and rejected offline mutation")
    corrupt_images(api,destination)
    actual=api.call("d-tx",removal)
    req(actual["sequence"]==4 and actual["changed"]==3 and api.info()["records"]==0,actual)
    req(json.loads(tail.read_bytes())["command"]["id"]=="remove" and api.data("d-audit")["records"]==0,"orphan not replaced")
    req(offline.data("d-replay")==prior,"offline image depended on live sidecar")
    print("PASS process exit 81 before commit left one invisible frame; a distinct successful commit replaced it without losing the archived data")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    args=cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura-data-storage-") as folder:
        exercise(args.exe.resolve(strict=True),Path(folder))
