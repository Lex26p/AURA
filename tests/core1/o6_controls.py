"""Check optimistic Q8 edits, diagnostics, revision integrity and independent R16 output."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from allocation_package import canonical, digest
from r17_suite import Session
from r19_numeric import EVIDENCE, EXAMPLES, ROOT, U64_MAX, load, observe, sha


REPORT=ROOT/"evidence/optimization/o6-controls.json"
BASE="3b5b941e8a1b80082f49373e765c8ee4aa7c0248"
WORDS=[3,U64_MAX,2,5,1,7,2,3]


@contextmanager
def file_change(path,data):
    original=path.read_bytes()
    try:
        path.write_bytes(data)
        yield
    finally:
        path.write_bytes(original)


def structural_cases(work):
    source=work/"project.cj1"
    shutil.copyfile(EXAMPLES/"group-u64.cj1",source)
    for entry in load(source)["modules"]:
        name=entry["source"]
        shutil.copyfile(EXAMPLES/name,work/name)
    session=Session(work,source)
    initial=session.call("Init",source=str(source))
    base=session.rev
    before=session.directory
    target=session.find("sumValues","function")
    main=session.find("main","function")
    site,=session.call("Query",relation="calls",id=target["id"],fields=["id","hash","definition"])["items"]
    old,=[node for node in session.ops(target) if node["name"]=="+"]
    intent=load(EVIDENCE/"r19-ai.json")["changes"]
    intent[0]["target"]=initial["project"]
    intent[3]["target"]=site["id"]
    assert intent[3]["expect"]["hash"]==site["hash"]
    intent[4]["target"]=old["id"]
    original_hashes={p.name:sha(p) for p in (before/"source").iterdir()}

    bad_operand={"op":"argument","target":site["id"],"index":2,"value":True}
    error=session.call("Validate",expected="ValidationFailed",changes=[*intent,bad_operand])
    diagnostic,=error["compilerDiagnostics"]
    assert diagnostic["code"]=="StructuredTypeMismatch" and diagnostic["types"]==["Value","Bool"]
    assert error["definition"]==main["id"] and error["operation"]==site["id"] and error["dependencies"]
    looked_up=session.call("Get",id=error["operation"],fields=["id","definition","operands"])["item"]
    assert looked_up["definition"]==main["id"] and looked_up["operands"][2] is not True
    preview=session.call("Validate",changes=intent)
    assert not preview["published"] and preview["analysis"]["reused"]
    cursor=session.call("Query",relation="operations",id=main["id"],fields=["id"],limit=1)["nextCursor"]
    assert cursor
    cases={"repair":{"diagnostic":diagnostic,"address":site["id"],"originalOperand":looked_up["operands"][2],
                     "definition":main["id"],"dependencyCount":len(error["dependencies"])}}

    def refused(name,code,**extra):
        request={"changes":intent,**extra}
        result=session.call("Patch",expected=code,**request)
        cases[name]={"code":result["code"],"reason":result["reason"],"currentIntact":True}
        return result

    module=work/"group-u64-values.cj1"
    with file_change(module,module.read_bytes()+b" "):
        refused("changedOwnerModule","RevisionConflict")
    profile=load(source)
    extra={"id":"scalar-fp","version":1}
    profile["project"]["requires"].append(extra)
    profile["project"]["catalogs"]["scalar-fp"]=1
    assert profile["project"]["requires"]==load(EXAMPLES/"group-f64.cj1")["project"]["requires"]
    assert profile["project"]["catalogs"]==load(EXAMPLES/"group-f64.cj1")["project"]["catalogs"]
    with file_change(source,canonical(profile)):
        err=refused("changedOwnerProfile","RevisionConflict")
        assert err["reason"]=="source files changed" and err["expected"]["project"]!=err["actual"]["project"]
        cases["changedOwnerProfile"].update(added=extra,unchangedBase=base)
    with patch.dict(os.environ,{"AURA_MAX_SPECIALIZATIONS":"125"}):
        assert refused("changedBudget","ValidationFailed")["reason"]=="StaleCache"

    # Inject a different measured analyzer identity into the real admission path
    # without changing the compiler files used by other workspaces.
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import ai_cli
    import ai_incremental
    from ai_common import Fault
    real=ai_incremental.file_hash
    analyzer=ROOT/"native/core1-compiler/structured_semantic.py"
    alternate=digest(analyzer.read_bytes()+b"\n")
    def changed_hash(path):
        return alternate if Path(path)==analyzer else real(path)
    try:
        with patch.object(ai_incremental,"file_hash",side_effect=changed_hash):
            ai_cli.dispatch(session.store,{"baseRevision":base,"changes":intent},"patch")
    except Fault as exc:
        assert exc.code=="ValidationFailed" and exc.context["reason"]=="StaleCache"
        assert session.directory==before
        cases["changedAnalyzerIdentity"]={"original":real(analyzer),"injected":alternate,
                                         "code":exc.code,"reason":exc.context["reason"],"currentIntact":True}
    else:
        raise AssertionError("different analyzer identity admitted")

    other=work/"other"
    other.mkdir()
    peer=Session(other,source)
    other_initial=peer.call("Init",source=str(source))
    assert other_initial["project"]!=initial["project"] and other_initial["artifactHash"]==initial["artifactHash"]
    misuse=peer.call("Patch",expected="RevisionConflict",baseRevision=base,changes=intent)
    wrong=peer.call("Patch",expected="UnknownID",changes=intent)
    cases["foreignWorkspace"]={"foreignBase":misuse["code"],"foreignElements":wrong["code"],
                               "differentProjectIDs":True,"sameInitialELF":True}
    peer_base=peer.rev
    peer_target=peer.find("sumValues","function")
    peer_main=peer.find("main","function")
    add,=[node for node in peer.ops(peer_target) if node["name"]=="+"]
    single=peer.call("Patch",changes=[{"op":"replace","target":add["id"],
                     "expect":{"hash":add["hash"]},"value":["+",["+","x.n","y.n"],1]}])
    assert single["analysis"]["analyzed"]==["sumValues"] and single["analysis"]["reused"]
    untouched=peer.find("main","function")
    assert peer.find("sumValues","function")["id"]==peer_target["id"]
    assert (untouched["id"],untouched["hash"])==(peer_main["id"],peer_main["hash"])
    body=peer.call("Diff",fromRevision=peer_base,toRevision=peer.rev,limit=1000)
    assert any(row["change"]=="changed" and row["value"]["id"]==peer_target["id"] and
               "body" in row["value"]["aspects"] for row in body["items"])
    cases["singleDefinition"]={"target":peer_target["id"],"unchangedMain":peer_main["id"],
        "analysis":single["analysis"],"diff":body["summary"],"verify":peer.call("Verify")["buildID"],
        "output":observe(peer.directory/"program",WORDS,[0,2,1,8,2,10])["actual"]}
    cache=before/"cache.json"
    contents=load(cache)
    value=session.find("Value","type")
    tracked=sorted(key for key,row in contents["entries"].items() if "Value" in row["types"])
    assert "sumValues" in tracked
    cache_hash=sha(cache)
    ext=session.call("Validate",expected="ValidationFailed",changes=[
        {"op":"add","target":value["id"],"kind":"field","value":["extension","U64"]}])
    record_error,=ext["compilerDiagnostics"]
    assert record_error["code"]=="InvalidCore1CJ1" and record_error["detail"]=="record arity",record_error
    assert sha(cache)==cache_hash and session.directory==before
    cases["changedLayoutWithIntactCache"]={"type":value["id"],"cacheHash":cache_hash,
        "previousInstancesReadingValue":tracked,"diagnostic":record_error,"mutation":"append Value.extension:U64"}
    name=next(iter(contents["entries"]))
    bad_cache={**contents,"entries":dict(contents["entries"])}
    del bad_cache["entries"][name]
    with file_change(cache,canonical(bad_cache)):
        err=refused("incompleteSemanticCache","StaleCache")
        assert err["expected"]!=err["actual"]
    with file_change(cache,cache.read_bytes()+b" "):
        refused("changedCacheHash","StaleCache")
    obsolete=load(cache)
    obsolete["entries"][name]["dependencies"]="sha256:"+"f"*64
    with file_change(cache,canonical(obsolete)):
        refused("changedStoredDependencyHash","StaleCache")
    index_path=before/"index.json"
    incomplete=load(index_path)
    del incomplete["nodes"][target["id"]]
    with file_change(index_path,canonical(incomplete)):
        err=refused("projectionMissingDefinition","VerificationFailed")
        assert err["expected"]!=err["actual"]
    refused("unknownID","UnknownID",changes=[{"op":"remove","target":initial["project"]+":function:"+"f"*24}])
    refused("oldNodeHash","StaleID",changes=[{"op":"replace","target":old["id"],
            "expect":{"hash":"sha256:"+"0"*64},"value":["+","x.n","y.n"]}])
    obj=before/"program.build/structured.o"
    with file_change(obj,obj.read_bytes()+b" "):
        err=refused("changedObject","BuildFailed")
        assert err["detail"]["code"]=="ObjectIdentity",err
        verifier=session.call("Verify",expected="VerificationFailed")
        assert verifier["compilerDiagnostics"][0]["code"]=="ObjectIdentity",verifier
        cases["changedObject"].update(compiler="ObjectIdentity",independentVerify=verifier["code"])

    # Both clients validate first; each submits its same base at one barrier.
    second=Session(work,source)
    second.rev=base
    assert second.call("Validate",changes=intent)["analysis"]==preview["analysis"]
    ready=Barrier(2)
    def compete(label):
        req={"action":"Patch","baseRevision":base,"changes":intent,"reason":label}
        ready.wait(timeout=20)
        p=subprocess.run(["sh",ROOT/"aura-ai","--workspace",session.store],input=canonical(req),
                         capture_output=True,timeout=600)
        assert not p.stderr
        return p.returncode,json.loads(p.stdout)
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies=sorted(pool.map(compete,("Q8 writer 1","Q8 writer 2")),key=lambda row:row[0])
    (ok,winner),(bad,loser)=replies
    assert (ok,bad)==(0,1) and winner["status"]=="Accepted"
    assert loser["status"]=="Rejected" and not loser["published"] and loser["diagnostics"][0]["code"]=="RevisionConflict"
    session.rev=winner["revision"]
    assert os.readlink(session.store/"current")=="revisions/"+session.rev[7:]
    changed=winner["result"]
    assert preview["analysis"]==changed["analysis"]
    assert len(list((session.store/"revisions").iterdir()))==2
    assert session.find("main","function")["id"]==main["id"]
    assert session.find("sumValues","function")["id"]==target["id"]
    assert session.call("Get",id=site["id"])["item"]["operands"][0]=="combine"
    rejected=session.call("Get",expected="StaleID",id=old["id"])
    old_cursor=session.call("Query",expected="StaleID",relation="operations",id=main["id"],limit=1,
                            fields=["id"],cursor=cursor)
    stale=refused("postValidateConflict","RevisionConflict",baseRevision=base)
    cases["winner"]={"new":session.rev,"loser":loser["diagnostics"][0]["code"],"winnerCount":1,
                     "retiredElement":rejected["code"],"oldCursor":old_cursor["code"],"staleBase":stale["code"]}
    delta=session.call("Diff",fromRevision=base,toRevision=session.rev,limit=1000)
    assert delta["summary"]["semantic"]>0 and delta["summary"]["edges"]>0
    assert [r["revision"] for r in session.call("History")["items"]]==[session.rev,base]
    built=session.call("Build",compareFull=True)
    verified=session.call("Verify")
    assert built["incremental"]["reference"]["identical"]
    assert verified["artifactHash"]==sha(session.directory/"program")==built["incremental"]["reference"]["elf"]
    assert {p.name:sha(p) for p in (before/"source").iterdir()}==original_hashes
    assert sha(before/"program")==initial["artifactHash"]
    old_verify=session.call("Verify",revision=base)
    assert old_verify["buildID"]==initial["buildID"]
    cases["integrity"]={"analysis":preview["analysis"],"diff":delta["summary"],
        "buildID":built["buildID"],"verified":verified["buildID"],"cleanBuild":built["incremental"]["reference"],
        "baseVerify":old_verify["buildID"],"sourcesAtBase":original_hashes,
        "before":observe(before/"program",WORDS,[0,2,1,7,2,8]),
        "after":observe(session.directory/"program",WORDS,[0,2,1,8,2,10])}
    return cases


if __name__=="__main__":
    with TemporaryDirectory(prefix="aura-o6-controls-") as tmp:
        cases=structural_cases(Path(tmp))
    inherited=load(EVIDENCE/"r17-edits.json")["negative"]["15"]
    assert inherited["code"]=="ValidationFailed" and inherited["compilerCodes"]==["WitnessSignature"]
    abi=load(EVIDENCE/"r14-abi.json")["rejected"]["provider-layout"]
    assert abi=="IncompatibleForeignABI"
    historical={f:sha(EVIDENCE/f) for f in ("r17-edits.json","r14-abi.json","r19-ai.json")}
    implementation={name:sha(ROOT/"native/core1-compiler"/name) for name in
                    ("ai_cli.py","ai_query.py","ai_workspace.py","ai_incremental.py","ai_object_worker.py")}
    REPORT.write_bytes(canonical({"format":"AURA.O6.Controls/1","base":BASE,"status":"Accepted","test":sha(Path(__file__)),
        "cases":cases,"retainedDiagnostics":{"witness":inherited,"providerABI":abi},"historical":historical,
        "implementation":implementation})+b"\n")
    print("Accepted Q8 diagnostics, stale inputs, competing writers, revision integrity, clean and independent Verify")
