"""Exercise addressed edits and the first sixteen R17 refusal classes through the wire."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[2]


def call(store,action,**kw):
    p=subprocess.run(["sh",ROOT/"aura-ai","--workspace",store],input=json.dumps({"action":action,**kw}),
                     text=True,capture_output=True,timeout=420)
    assert not p.stderr,(action,p.stderr)
    result=json.loads(p.stdout)
    assert (p.returncode==0)==(result["status"]=="Accepted"),result
    return result


def accepted(result):
    assert result["status"]=="Accepted",result
    return result["revision"]


def read(store,name):
    return json.loads((store/"current"/(name+".json")).read_bytes())


def lookup(index,kind,name):
    found=[row for row in index["nodes"].values() if row["kind"]==kind and row["qualified"]==name]
    assert len(found)==1,(kind,name)
    return found[0]["id"]


def sources(store):
    return {p.name:sha256(p.read_bytes()).hexdigest() for p in (store/"current/source").glob("*.cj1")}


def duplicate_anchor(store,index,a,b):
    # The editor allocates IDs. Even if two retained containers are assigned the
    # same logical function ID inside the index, the candidate must be refused.
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    from ai_common import Fault
    from ai_index import build
    directory=store/"current/source"
    model=json.loads((directory/"project.cj1").read_bytes())
    model["modules"]=[json.loads((directory/row["source"]).read_bytes()) if "source" in row else row
                      for row in model["modules"]]
    pins={tuple(index["nodes"][key]["path"]):a for key in (a,b)}
    try:
        build(model,None,namespace=index["project"],anchors=pins)
    except Fault as exc:
        assert exc.code=="InvalidPatch" and exc.detail=="duplicate logical identity",(exc.code,exc.detail)
        return exc.detail
    raise AssertionError("accepted duplicate logical function ID")


def run(temp):
    store=temp/"physical"
    other=temp/"scheduler"
    def init(pair):
        folder,project=pair
        return accepted(call(folder,"Init",source=str(ROOT/"examples"/project/"project.cj1")))
    with ThreadPoolExecutor(max_workers=2) as workers:
        base,foreign_base=workers.map(init,[(store,"physical-memory"),(other,"process-scheduler")])
    print("Initialized PMM and scheduler",flush=True)
    first=read(store,"index")
    namespace=first["project"]
    module=lookup(first,"module","buddy")
    base_inputs=sources(store)
    def add(target,kind,value,alias):
        return {"op":"add","target":target,"kind":kind,"value":value,"as":alias}
    def fn(name,params,ret):
        return {"id":name,"params":params,"result":"U64","locals":[],"body":[["return",ret]]}
    changes=[add(namespace,"module",{"id":"editSuite","types":[],"functions":[]},"m"),
             add("$m","type",{"id":"EditRecord","fields":[["head","U64"]]},"record"),
             add("$record","field",["tail","U64"],"field"),
             add("$m","type",{"id":"EditChoice","variants":[["Off","Unit"]]},"sum"),
             add("$sum","variant",["On","U64"],"variant"),
             add("$m","function",fn("editPublic",[["v","U64"]],7),"export"),
             {"op":"visibility","target":"$export","value":"public"},
             add("$m","function",fn("editClient",[["x","U64"]],["call","editPublic","x"]),"client"),
             add("$m","function",fn("editPublicExtra",[],9),"similar")]
    r1=accepted(call(store,"Patch",baseRevision=base,changes=changes))
    idx=read(store,"index")
    export=lookup(idx,"function","editSuite.editPublic")
    client=lookup(idx,"function","editSuite.editClient")
    similar=lookup(idx,"function","editSuite.editPublicExtra")
    record=lookup(idx,"type","editSuite.EditRecord")
    temp_module=lookup(idx,"module","editSuite")
    field=lookup(idx,"field","editSuite.EditRecord.tail")
    variant=lookup(idx,"variant","editSuite.EditChoice.On")
    ret=next(n["id"] for n in idx["nodes"].values() if n.get("definition")==export and n["name"]=="return")
    original_body_id=ret
    before=idx["nodes"][similar]["hash"]
    edits=[{"op":"rename","target":export,"name":"editPublished"},
           {"op":"move","target":export,"to":module},
           {"op":"fieldType","target":field,"value":"U32"},
           {"op":"rename","target":variant,"name":"Ready"},
           {"op":"replace","target":ret,"value":["return",8],"as":"end"},
           {"op":"argument","target":"$end","index":0,"value":7},
           {"op":"insert","target":"$end","after":False,"value":["do",0],"as":"probe"},
           {"op":"remove","target":"$probe"}]
    r2=accepted(call(store,"Patch",baseRevision=r1,changes=edits))
    print("Published additions, rename, move and operation edits",flush=True)
    index=read(store,"index")
    assert lookup(index,"function","buddy.editPublished")==export
    assert lookup(index,"function","editSuite.editClient")==client
    assert lookup(index,"function","editSuite.editPublicExtra")==similar
    assert index["nodes"][similar]["hash"]==before
    assert index["nodes"][field]["signature"]["type"]=="U32"
    assert lookup(index,"variant","editSuite.EditChoice.Ready")==variant
    assert original_body_id not in index["nodes"]
    assert any(e["source"]==client and e["target"]==export and e["kind"]=="call" for e in index["edges"])
    stable=sources(store)
    scheduler_index=read(other,"index")
    other_fn=lookup(scheduler_index,"function","registry.taskOffset")
    is_power=lookup(index,"function","buddy.isPower")
    span=lookup(index,"type","buddy.Span")
    generic=next(n["id"] for n in index["nodes"].values() if n["kind"]=="function" and n["name"]=="mapSort")
    cases={}
    def refuses(number,code,changes,*,folder=store,base_revision=r2,**options):
        snapshot=sources(folder)
        pointer=(folder/"current").resolve()
        rr=call(folder,"Patch",baseRevision=base_revision,changes=changes,**options)
        assert rr["status"]=="Rejected" and not rr["published"] and rr["diagnostics"][0]["code"]==code,(number,rr)
        assert sources(folder)==snapshot and (folder/"current").resolve()==pointer,number
        diag=rr["diagnostics"][0]
        cases[number]={"code":diag["code"],"stage":diag["stage"],"reason":diag["reason"],
                       "compilerCodes":[d["code"] for d in diag.get("compilerDiagnostics",[])],
                       "oldRevisionAccessible":True}
    def rm(target,**guards):
        return {"op":"remove","target":target,"expect":guards}
    named_field=lookup(index,"field","buddy.Span.start")
    synchronized=[{"op":"rename","target":target,"name":name} for target,name in
                  ((named_field,"firstPage"),(span,"PhysicalSpan"),(is_power,"isPowerOfTwo"))]
    assert accepted(call(store,"Validate",baseRevision=r2,changes=synchronized))==r2
    refuses(1,"UnknownID",[rm(namespace+":function:"+"f"*24)])
    refuses(2,"UnknownID",[rm(namespace+":operation:"+"f"*24)])
    refuses(3,"StaleID",[rm(ret)])
    refuses(4,"InvalidPatch",[add(temp_module,"function",fn("sameEdit",[],1),"new"),
                              add(temp_module,"function",fn("sameEdit",[],2),"again")])
    cases[4]["duplicateLogicalID"]=duplicate_anchor(store,index,export,client)
    refuses(5,"UnknownID",[rm(other_fn)])
    refuses(6,"RevisionConflict",[rm(field)],revision=r1)
    refuses(7,"StaleID",[rm(field,parent=temp_module)])
    refuses(8,"StaleID",[rm(field,hash="sha256:"+"f"*64)])
    # A second writer submits the same optimistic base after a committed edit.
    refuses(9,"RevisionConflict",[rm(variant)],base_revision=r1)
    refuses(10,"DependencyConflict",[rm(span)])
    refuses(11,"DependencyConflict",[rm(is_power)])
    refuses(12,"DependencyConflict",[{"op":"rename","target":is_power,"name":"renamedPower","updateReferences":False}])
    public_change={"op":"signature","target":export,"value":{"params":[["v","U64","mut"]]}}
    refuses(13,"DependencyConflict",[public_change])
    ack={"op":"acknowledge","target":client,"expect":{"hash":index["nodes"][client]["hash"]}}
    assert accepted(call(store,"Validate",baseRevision=r2,changes=[public_change,ack]))==r2
    f=lookup(index,"field","buddy.Span.start")
    refuses(14,"ValidationFailed",[{"op":"fieldType","target":f,"value":"Span"}])
    assert cases[14]["compilerCodes"]==["RecursiveValueLayout"],cases[14]
    refuses(15,"ValidationFailed",[{"op":"signature","target":generic,
                                   "value":{"witnessParams":[["before",["T"],"Bool"]]}}])
    worker=lookup(scheduler_index,"function","loads.rangeStart")
    first_op=next(n for n in scheduler_index["nodes"].values() if n.get("definition")==worker and n.get("sourcePath")==[0])
    refuses(16,"ValidationFailed",[{"op":"insert","target":first_op["id"],"after":False,"value":["write",1]}],
            folder=other,base_revision=foreign_base)
    assert cases[16]["compilerCodes"]==["WorkerAffinity"],cases[16]
    cases[16]["workerRoot"]="scheduler.dispatchLoop"
    cases[16]["changedHelper"]="loads.rangeStart"
    # Block replacement, operation removal, field/variant, definition and module
    # deletion are checked jointly on the final candidate, including old clients.
    cleanup=[{"op":"block","target":client,"block":"body","value":[["return",0]]},
             rm(export),rm(field),rm(variant),rm(record),rm(temp_module)]
    r3=accepted(call(store,"Patch",baseRevision=r2,changes=cleanup))
    assert not set((export,field,variant,record,client,temp_module))&read(store,"index")["nodes"].keys()
    assert (store/"revisions"/r2[7:]/"source").is_dir()
    for name,pin in base_inputs.items():
        assert sha256((store/"revisions"/base[7:]/"source"/name).read_bytes()).hexdigest()==pin
    assert len(stable)>len(base_inputs)
    return {"status":"Accepted","negative":cases,"forms":sorted({e["op"] for e in changes+edits+cleanup+[ack,public_change]}),
            "retainedRenamedID":export,"unrelatedNameIntact":similar,"revisions":[base,r1,r2,r3],
            "projects":["physical-memory","process-scheduler"],"publicABIRevalidated":True,
            "resolvedRename":["buddy.isPower","buddy.Span","buddy.Span.start"]}


if __name__=="__main__":
    with TemporaryDirectory(prefix="aura-r17-edits-") as tmp:
        result=run(Path(tmp))
    result["test"]="sha256:"+sha256(Path(__file__).read_bytes()).hexdigest()
    (ROOT/"evidence/core1/r17-edits.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted structural edits, 16 refusals, historical snapshots and reviewed public ABI")
