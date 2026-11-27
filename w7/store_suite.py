"""SQLite publication, repair, pinned compilation and Linux process-death qualification."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict
import json
from multiprocessing import get_context
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from threading import Event

from w1.wire import Failure, cj1
from w7.mod_inputs import chain, seal
from w7.store import Store

HERE = Path(__file__).resolve().parent


def replacement(byte):
    return {"id":"done","op":"return","version":1,"args":[{"u8":byte}]}


def amend(db,pin,value,request):
    old = db.read(pin,"leaf","secret",part="block",block="entry")
    return db.patch_node(pin,"leaf","secret","entry","done",replacement(value),
                         expected_module_hash=old["moduleHash"],request_id=request)


def semantic(pkgs):
    return {m["id"]:m for m in pkgs["modules"]}


def must_reject(code, action):
    try:
        action()
    except Failure as exc:
        assert exc.item["code"] == code,(code,exc.item)
        return exc.item
    raise AssertionError("expected " + code)


def race_worker(path,pin,byte,barrier,queue):
    with Store(path) as db:
        barrier.wait(30)
        try:
            result = amend(db,pin,byte,"race"+str(byte))
            queue.put(("Published",asdict(result)))
        except Failure as exc:
            queue.put((exc.item["code"],exc.item["rule"]))


def crash_worker(path,pin,pkg,after):
    with Store(path) as db:
        if after:
            db.publish(pkg, expected=pin, request_id="last-write")
        else:
            # Stop after the actual candidate, HEAD and receipt SQL statements,
            # before the context manager is given a chance to COMMIT or ROLLBACK.
            with db.transaction(write=True):
                db._publish(pkg, pin, "last-write")
                os._exit(82)
        os._exit(83)


def main():
    from w5.driver import build
    from w7.runner import validate
    rows = []
    ctx = get_context("spawn")
    retained = HERE/"artifacts"/"mod"/"store"
    retained.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aura-w7-sql-") as scratch:
        tmp = Path(scratch)
        path = tmp/"project.db"
        _, pkg = chain(2)
        with Store(path) as db:
            r1 = db.publish(cj1.encode(pkg),expected=None,request_id="initial")
            assert r1 == db.publish(cj1.encode(pkg),expected=None,request_id="initial")
            assert db.pin(r1.project,revision=r1.revision)==r1
            signature = db.read(r1,"app","run",part="signature")
            assert "blocks" not in signature["value"] and signature["value"]["result"]=="U8"
            oneblock = db.read(r1,"leaf","secret",part="block",block="entry")
            assert oneblock["value"]["terminator"] == replacement(71)
            rows.append({"case":"immutable-cj1-and-projections","pin":asdict(r1),
                         "signature":signature["value"],"moduleHash":oneblock["moduleHash"]})
        ready, resume = Event(),Event()
        def waiting_builder(*args,**kwargs):
            ready.set()
            if not resume.wait(45):
                raise RuntimeError("publication did not complete")
            return build(*args,**kwargs)
        def first_build():
            with Store(path) as db:
                return db.build(r1,retained/"revision-one",builder=waiting_builder,keep_intermediates=True)
        with ThreadPoolExecutor(max_workers=1) as pool:
            worker = pool.submit(first_build)
            try:
                assert ready.wait(30)
                with Store(path) as db:
                    r2 = amend(db,r1,72,"change-byte")
                    assert amend(db,r1,72,"change-byte")==r2
                    old = db.project(r1)
                    new = db.project(r2)
                    oldmods,newmods = semantic(old),semantic(new)
                    assert oldmods["app"]==newmods["app"]
                    rewound = deepcopy(newmods["leaf"])
                    secret = next(d for d in rewound["definitions"] if d["id"]=="secret")
                    secret["body"]["blocks"][0]["terminator"] = replacement(71)
                    assert rewound==oldmods["leaf"]
                    hashes = [cj1.digest("interface",cj1.public_view(m,"api",r1.project)) for m in (oldmods["leaf"],newmods["leaf"])]
                    assert hashes[0]==hashes[1]
                    assert db.read(r2,"app","run",part="signature")["moduleHash"] == signature["moduleHash"]
                    assert db.read(r2,"leaf","secret",part="block",block="entry")["moduleHash"] != oneblock["moduleHash"]
                    rows.append({"case":"partial-edit-preserves-hidden-fields-ids-independent-module-and-interface",
                                 "pin":asdict(r2),"interfaceHash":hashes[0]})
            finally:
                resume.set()
            first_manifest = worker.result(timeout=180)
        with Store(path) as db:
            assert db.pin(r1.project) == r2
            assert db.pin(r1.project,revision=r1.revision) == r1
            again = db.build(r1,tmp/"reopened",keep_intermediates=True)
            newer = db.build(r2,retained/"revision-two",keep_intermediates=True)
            assert first_manifest==again
            assert (retained/"revision-one").read_bytes()==(tmp/"reopened").read_bytes()
            assert newer["artifactHash"] != again["artifactHash"]
            for name,pin,observed in (("revision-one",r1,71),("revision-two",r2,72)):
                source = retained/(name+".cj1")
                source.write_bytes(cj1.encode(db.project(pin)))
                report = validate(source,retained/name,expected={"exitCode":observed,"stdoutHex":bytes([observed,0]).hex(),
                                  "stderrHex":"","packetsHex":[bytes([observed,0]).hex()]})
                if report["status"]!="Accepted":
                    raise AssertionError((name,report["diagnostics"]))
            rows.append({"case":"publish-during-actual-build-pinned-R1-and-reopen","r1":first_manifest["artifactHash"],
                         "reopenedR1":again["artifactHash"],"r2":newer["artifactHash"],"observed":[71,72]})
            code=must_reject("StaleBase",lambda:amend(db,r1,73,"different-request"))
            rows.append({"case":"reject-stale-base","diagnostic":code})
            code=must_reject("RequestReuse",lambda:amend(db,r1,78,"change-byte"))
            rows.append({"case":"reject-reused-request","diagnostic":code})
            code=must_reject("StaleBase",lambda:db.patch_node(r2,"leaf","secret","entry","done",replacement(74),
                             expected_module_hash=oneblock["moduleHash"],request_id="wrong-hash"))
            rows.append({"case":"reject-stale-record-hash","diagnostic":code})
            prior_count = db.db.execute("SELECT count(*) FROM objects").fetchone()[0]
            bad_node = dict(replacement(1),args=[{"bool":True}])
            code=must_reject("TypeMismatch",lambda:db.patch_node(r2,"leaf","secret","entry","done",bad_node,
                             expected_module_hash=db.read(r2,"leaf","secret")["moduleHash"],request_id="bad-types"))
            assert db.pin(r1.project)==r2 and db.db.execute("SELECT count(*) FROM objects").fetchone()[0]==prior_count
            rows.append({"case":"atomic-rejection-rollback-object-and-head","diagnostic":code})
            fake = db.project(r2)
            fake["snapshot"]["identities"][0]["birth"] = "other-origin"
            fake=seal(fake,"other-birth",r2.revision)
            code=must_reject("IdentityCollision",lambda:db.publish(fake,expected=r2,request_id="other-birth"))
            rows.append({"case":"reject-independent-rebirth","diagnostic":code})
            tomb = db.project(r2)
            extra = {"module":"leaf","def":"removed","birth":"historical-create","live":False}
            tomb["snapshot"]["identities"].append(extra)
            tomb=seal(tomb,"retain-tombstone",r2.revision)
            tpin=db.publish(tomb,expected=r2,request_id="retain-tombstone")
            remove=db.project(tpin)
            remove["snapshot"]["identities"].remove(extra)
            remove=seal(remove,"forget-tombstone",tpin.revision)
            code=must_reject("IdentityCollision",lambda:db.publish(remove,expected=tpin,request_id="forget-tombstone"))
            rows.append({"case":"tombstone-remains-reserved","diagnostic":code})
        shutil.copyfile(path,retained/"project.sqlite")
        barrier, responses = ctx.Barrier(2), ctx.Queue()
        procs=[ctx.Process(target=race_worker,args=(path,tpin,value,barrier,responses)) for value in (73,74)]
        for proc in procs:
            proc.start()
        answers=[responses.get(timeout=60) for _ in procs]
        for proc in procs:
            proc.join(60)
            assert proc.exitcode==0
        assert sorted(a[0] for a in answers)==["Published","StaleBase"]
        rows.append({"case":"concurrent-writers-CAS","decisions":sorted(a[0] for a in answers)})
        with Store(path) as db:
            head=db.pin(r2.project)
            assert head.generation==tpin.generation+1
            successor=seal(db.project(head),"after-restart",head.revision)
        for after in (False,True):
            proc=ctx.Process(target=crash_worker,args=(path,head,successor,after))
            proc.start(); proc.join(60)
            assert proc.exitcode==(83 if after else 82),proc.exitcode
            with Store(path) as db:
                current=db.pin(r2.project)
                count=db.db.execute("SELECT count(*) FROM receipts WHERE request='last-write'").fetchone()[0]
                assert count==int(after)
                if after:
                    assert current==db.publish(successor,expected=head,request_id="last-write")
                    assert current.generation==head.generation+1
                else:
                    assert current==head
                    assert not db.db.execute("SELECT 1 FROM objects WHERE address=?",(successor["revisionID"],)).fetchone()
                rows.append({"case":"process-death-"+("after" if after else "before")+"-commit","childExit":proc.exitcode,
                             "receiptCount":count,"head":current.revision})
        with Store(path) as db:
            saved=db.project(current)
            mod=semantic(saved)["leaf"]
            key=cj1.module_hash(current.project,mod)
            backup=cj1.encode({"kind":"module","owner":current.project,"value":mod})
            # Act as independent media fault injector on a disposable local database.
            db.db.execute("UPDATE objects SET raw=? WHERE address=?",(b"{}",key))
            corrupt=must_reject("Integrity",lambda:db.project(current))
            wrong=must_reject("Integrity",lambda:db.restore_object("record",key,b"{}"))
            db.restore_object("record",key,backup)
            assert db.project(current)==saved
            db.db.execute("DROP INDEX revision_lookup")
            assert db.pin(r1.project,revision=r1.revision)==r1
            with Store(path) as reopened:
                assert reopened.pin(r1.project,revision=r1.revision)==r1
                assert reopened.db.execute("SELECT 1 FROM sqlite_schema WHERE name='revision_lookup'").fetchone()
            rows.append({"case":"corrupt-object-fails-closed-verified-repair-and-index-recovery","corruption":corrupt,
                         "wrongBackup":wrong,"restoredAddress":key})
            journal=db.db.execute("PRAGMA journal_mode").fetchone()[0]
            sync=db.db.execute("PRAGMA synchronous").fetchone()[0]
            assert (journal,sync)==("delete",3)
    results=HERE/"results"
    results.mkdir(exist_ok=True)
    (results/"store.json").write_text(json.dumps({"status":"Accepted","sqliteVersion":sqlite3.sqlite_version,
          "journal":journal,"synchronous":"EXTRA","scope":"local Linux filesystem; process death, recovery and CAS; no power-loss test",
          "cases":rows},ensure_ascii=False,indent=2)+"\n")
    print("SQLite:",len(rows),"cases",flush=True)


if __name__=="__main__":
    main()
