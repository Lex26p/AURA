"""One JSON request per invocation; an accepted revision selects a complete CJ1 project."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import uuid

import cli
import bootstrap
from ai_common import Fault, identity, page, require
from ai_workspace import Revision, head, load, materialize, module_nodes, open_workspace, publish, record_at, snapshot, staging, write
from core1_profile import ProfileError, _unique
from publication import canonical, digest, file_hash


FORMAT="AURA.StructuralInterface/1"


def package_read(req):
    from module_package import admit as admit_package
    path=req["package"]
    require(isinstance(path,str),"InvalidRequest","package must be a local .aulib path")
    pkg,pin=admit_package(Path(path).read_bytes())
    require(req.get("contentHash",pin["contentHash"])==pin["contentHash"],"StaleID","different package revision")
    rows=[{"category":key.split("/",1)[0],"name":key.split("/",1)[1],**decl}
          for key,decl in sorted(pkg["public"]["exports"].items())]
    if "id" in req:
        rows=[r for r in rows if r["id"]==req["id"]]
        require(rows,"UnknownID","unknown exported package definition")
    return {**page(rows,req,[pin["contentHash"],req.get("id")]),"package":pin,"requires":pkg["requires"]}


def compiler_verify(program,source,build_id,provider):
    args=["sh",cli.ROOT/"aura","verify",program,"--source",source,"--build-id",build_id]
    if provider:
        args.extend(["--ffi-provider",provider])
    proc=subprocess.run(args,capture_output=True)
    try:
        report=json.loads(proc.stdout)
    except ValueError:
        raise Fault("VerificationFailed","R16 verifier did not return JSON",actual=proc.returncode)
    require(proc.returncode==0 and report.get("buildID")==build_id,"VerificationFailed",
            "R16 verification rejected the product",compilerDiagnostics=report.get("diagnostics",[]))
    return report


def admit(model,old,anchors,visibility,seed):
    from ai_incremental import analyze, check_cache, environment, native
    from ai_index import build as index_model
    cache=old.item("cache") if old else None
    if old:
        require(cache["source"]==digest(canonical(old.model)),"StaleCache","cache source revision")
    try:
        if old and any(model["project"][k]!=old.model["project"][k] for k in ("catalogs","requires")):
            # The owner changed the language capabilities. Authenticate the old
            # cache in its own environment before admitting the new profile cold.
            check_cache(cache,old.receipt["cacheSeal"])
            previous_env=environment(old.model,native(old.model,None))
            require(previous_env==cache["environment"],"ValidationFailed","previous admission environment changed",
                    reason="StaleCache",expected=cache["environment"],actual=previous_env)
            previous_plan=old.item("plan")
            require(digest(canonical(previous_plan))==cache["plan"],"ValidationFailed","previous admission plan changed",
                    reason="StaleSemanticPlan",expected=cache["plan"])
            plan,current,stats=analyze(model)
            previous_entries=cache["entries"].keys()
            stats["invalidated"]=sorted(previous_entries)
            stats["removed"]=sorted(previous_entries-current["entries"].keys())
            stats["specializations"]["removed"]=sorted(set(previous_plan["specializations"])-set(plan["specializations"]))
            return plan,current,stats
        return analyze(model,cache=cache,expected_cache=old.receipt["cacheSeal"] if old else None)
    except (cli.Diagnostic,ProfileError) as exc:
        diagnostic=cli.diagnostic_record(exc)
        try:
            candidate=index_model(model,None,namespace=old.index["project"] if old else None,
                                  anchors=anchors,seed=seed,visibility=visibility)
        except (Fault,TypeError,KeyError,IndexError,ValueError):
            candidate=old.index if old else {"nodes":{},"edges":[]}
        context=diagnostic_context(candidate,diagnostic)
        if exc.code=="RecursiveValueLayout":
            from ai_graph import cycle_route
            context["dependencies"]=cycle_route(candidate)
        raise Fault("ValidationFailed",exc.code,compilerDiagnostics=[diagnostic],**context) from exc


def diagnostic_context(index,diagnostic):
    nodes=index["nodes"]
    key=diagnostic.get("definition")
    fn=next((n for n in nodes.values() if key and n.get("qualified")==key),None)
    found={}
    if fn:
        found["definition"]=fn["id"]
        found["dependencies"]=sorted({e["target"] for e in index["edges"] if e["source"]==fn["id"]})
        loc=diagnostic.get("sourcePath")
        if isinstance(loc,list):
            path=[*fn["path"],"body",*loc]
            op=next((n for n in nodes.values() if n["kind"]=="operation" and n["path"]==path),None)
            if op:
                found["operation"]=op["id"]
    t=diagnostic.get("type")
    if t:
        typ=next((n for n in nodes.values() if n["kind"]=="type" and n["name"]==t),None)
        if typ:
            found["type"]=typ["id"]
    return found


def analysis_result(stats,req,token):
    """Keep the familiar groups while bounding the combined number of returned entries."""
    rows=[]
    result={}
    for category,values in sorted(stats.items()):
        if isinstance(values,dict):
            result[category]={k:[] for k in values}
            for subgroup,names in sorted(values.items()):
                rows.extend((category,subgroup,n) for n in names)
        else:
            result[category]=[]
            rows.extend((category,None,n) for n in values)
    request={"limit":req.get("analysisLimit",1000),"cursor":req.get("analysisCursor")}
    selection=page(rows,request,["analysis",token])
    for category,subgroup,name in selection["items"]:
        target=result[category] if subgroup is None else result[category][subgroup]
        target.append(name)
    if selection["nextCursor"] or request["cursor"] is not None:
        result["page"]={k:selection[k] for k in ("total","nextCursor")}
    return result


def transact(store,req,old,action):
    from ai_incremental import build as build_program
    from ai_index import build as index_model
    from ai_patch import apply_patch,check_contracts
    if old:
        from ai_query import diff
    with staging(store) as bundle:
        if old:
            old.check_inputs()
            origin=old.receipt["origin"]
            origin_pins=old.receipt["originPins"]
            provider=old.receipt["provider"]
            retired=old.item("retired")
            visibility=old.item("visibility")
            frozen=old.receipt["pinnedModules"]
            changes=req.get("changes")
            require(isinstance(changes,list) and changes,"InvalidPatch","changes must be a nonempty list")
            seed=identity("proposal",[old.id,changes])
            model,anchors,visibility=apply_patch(old.model,old.index,changes,retired=retired,
                                                 frozen_modules=frozen,visibility=visibility,seed=seed)
            entry,pins=materialize(old,model,anchors,bundle/"source")
            namespace=old.index["project"]
        else:
            source=req.get("source")
            require(isinstance(source,str) and Path(source).is_file(),"InvalidRequest","source CJ1 required")
            origin=str(Path(source).absolute())
            provider=str(Path(req["provider"]).resolve(strict=True)) if req.get("provider") else None
            entry,model,pins=snapshot(Path(origin),bundle/"source")
            origin_pins=pins
            seed="initial"
            namespace="ai:"+uuid.uuid4().hex
            anchors,visibility,retired={}, {}, []
        plan,cache,stats=admit(model,old,anchors,visibility,seed)
        index=index_model(model,plan,namespace=namespace,anchors=anchors,seed=seed,visibility=visibility)
        if old:
            check_contracts(old.index,index,changes)
        change=diff(old.index,index) if old else {}
        if action=="validate":
            old.check_inputs()
            require(head(store)==old.id,"RevisionConflict","base revision changed")
            return old.id,{"validated":True,"published":False,"analysis":analysis_result(stats,req,seed),
                           "diff":diff_page(change,req,seed)}

        program=bundle/"program"
        build=build_program(entry,program,plan=plan,cache=cache,expected_cache=cache["seal"],
                            previous=old.program if old else None,previous_id=old.receipt["buildID"] if old else None,
                            provider=Path(provider) if provider else None,compare=req.get("compareFull",False))
        ir=Path(str(program)+".build")
        require(load(ir/"semantic-plan.json")==plan,"VerificationFailed","R16 plan differs from admitted plan")
        index=index_model(model,plan,namespace=namespace,anchors=anchors,seed=seed,
                          visibility=visibility,lowering=load(ir/"lowering-map.json"))
        change=diff(old.index,index) if old else {}
        if old:
            retired=sorted(set(retired)|(old.index["nodes"].keys()-index["nodes"].keys()))
        module_ids=module_nodes(index)
        frozen=[module_ids[i] for i,r in enumerate(load(entry)["modules"]) if "example" in r]
        build_record={k:v for k,v in build.items() if k not in ("elf","manifest")}
        values={"index":index,"plan":plan,"cache":cache,"retired":retired,"visibility":visibility,
                "diff":change,"analysis":stats,"build":build_record}
        for key,data in values.items():
            write(bundle/(key+".json"),data)
        receipt={"format":"AURA.StructuralRevision/1","project":namespace,"parent":old.id if old else None,
                 "reason":req.get("reason"),"origin":origin,"originPins":origin_pins,"provider":provider,
                 "entryFile":entry.name,"sources":pins,"sourceHash":digest(canonical(model)),
                 "previousSourceHash":old.receipt["sourceHash"] if old else None,
                 "pinnedModules":frozen,"buildID":build["buildID"],"artifactHash":build["artifactHash"],
                 "cacheSeal":cache["seal"],"validation":"Accepted",
                 "files":{k:file_hash(bundle/(k+".json")) for k in values}}
        # Validate response cursors before changing the accepted pointer.
        summary=analysis_result(stats,req,identity("revision",receipt))
        rid=publish(store,bundle,receipt,old.id if old else None)
        return rid,{"project":namespace,"source":str(store/"current/source"/entry.name),
                    "program":str(store/"current/program"),"buildID":build["buildID"],"artifactHash":build["artifactHash"],
                    "analysis":summary,"incremental":build.get("incremental"),"published":True}


def diff_page(change,req,token):
    rows=[{"change":k,"value":v} for k,group in change.items() if isinstance(group,list) for v in group]
    return {**page(rows,req,[token,"diff"]),"summary":{k:len(v) for k,v in change.items() if isinstance(v,list)}}


def dispatch(store,req,action):
    current=head(store)
    if action=="init":
        require(current is None,"RevisionConflict","workspace already initialized",actual=current)
        return transact(store,req,None,action)
    require(current is not None,"InvalidRequest","initialize workspace first")
    editing=action=="patch" or (action=="validate" and "changes" in req)
    if editing:
        base=req.get("baseRevision")
        require(isinstance(base,str),"InvalidRequest","baseRevision is required")
        require(req.get("revision",base)==base,"RevisionConflict","target revision differs from base",
                expected=base,actual=req.get("revision"))
        require(base==current,"RevisionConflict","base revision mismatch",
                expected=base,actual=current)
    rev=Revision(store,req.get("revision",current))
    require(req.get("project",rev.receipt["project"])==rev.receipt["project"],"UnknownID","other project")
    if editing:
        return transact(store,req,rev,action)
    if action=="validate":
        from ai_incremental import analyze
        rev.check_inputs()
        plan,_,stats=analyze(rev.model,cache=rev.item("cache"),expected_cache=rev.receipt["cacheSeal"])
        require(plan==rev.item("plan"),"ValidationFailed","changed semantic plan",reason="StaleSemanticPlan")
        return rev.id,{"validated":True,"published":False,"analysis":analysis_result(stats,req,[rev.id,"validate"])}
    if action=="query" and req.get("relation")=="analysis":
        return rev.id,analysis_result(rev.item("analysis"),req,rev.id)
    if action=="diff":
        from ai_query import diff
        a=req.get("fromRevision",rev.receipt["parent"])
        b=req.get("toRevision",rev.id)
        require(a,"InvalidRequest","fromRevision is required for initial revision")
        first,last=Revision(store,a),Revision(store,b)
        change=last.item("diff") if last.receipt["parent"]==first.id else diff(first.index,last.index)
        return last.id,diff_page(change,req,[a,b])
    if action=="history":
        rows=[]
        rid=rev.id
        while rid:
            _,r=record_at(store,rid)
            rows.append({k:r[k] for k in ("parent","reason","sourceHash","previousSourceHash","validation","buildID")}|
                        {"revision":rid})
            rid=r["parent"]
        return rev.id,page(rows,req,[rev.id,"history"])
    if action=="verify":
        rev.model
        for name in rev.receipt["files"]:
            rev.item(name)
        require(rev.item("cache")["plan"]==digest(canonical(rev.item("plan"))),"VerificationFailed",
                "stored plan differs from admission")
        report=compiler_verify(rev.program,rev.source,rev.receipt["buildID"],rev.receipt["provider"])
        require(file_hash(rev.program)==rev.receipt["artifactHash"],"VerificationFailed","revision ELF differs")
        return rev.id,report
    if action=="build":
        from ai_incremental import build
        rev.check_inputs()
        output=store/"builds"/rev.id[7:]/"program"
        output.parent.mkdir(parents=True,exist_ok=True)
        provider=rev.receipt["provider"]
        result=build(rev.source,output,plan=rev.item("plan"),cache=rev.item("cache"),expected_cache=rev.receipt["cacheSeal"],
                     previous=rev.program,previous_id=rev.receipt["buildID"],provider=Path(provider) if provider else None,
                     compare=req.get("compareFull",False))
        return rev.id,{**result,"program":str(output)}
    if action in ("get","inspect","query"):
        from ai_query import read
        uid=req.get("id")
        require(uid is None or isinstance(uid,str),"InvalidRequest","id must be a string")
        if uid in rev.item("retired"):
            raise Fault("StaleID","element was removed or replaced",element=req["id"])
        node=rev.index["nodes"].get(uid,{})
        part=req.get("part")
        source_needed=action=="get" and (req.get("body") is True or
                      isinstance(part,list) and part[:1]==["source"] or
                      node.get("kind")=="operation" and ("fields" not in req or "operands" in (req["fields"] or [])))
        model=rev.model if source_needed else None
        return rev.id,read(rev.index,model,action,req,rev.id)
    raise Fault("InvalidRequest","unknown action",actual=action)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",type=Path)
    parser.add_argument("--request",type=Path)
    options=parser.parse_args()
    store=None
    action=None
    try:
        raw=options.request.read_bytes() if options.request else sys.stdin.buffer.read()
        req=json.loads(raw,object_pairs_hook=_unique,parse_constant=lambda s:(_ for _ in ()).throw(ValueError(s)))
        require(isinstance(req,dict) and isinstance(req.get("action"),str),"InvalidRequest","JSON action required")
        require(req.get("format",FORMAT)==FORMAT,"InvalidRequest","unsupported format")
        require(type(req.get("compareFull",False)) is bool,"InvalidRequest","compareFull must be a boolean")
        require(req.get("reason") is None or isinstance(req["reason"],str),"InvalidRequest","invalid reason")
        action=req["action"].lower()
        if action=="inspect" and "package" in req:
            result=package_read(req)
            rid=result["package"]["contentHash"]
        else:
            require(options.workspace is not None,"InvalidRequest","workspace path is required")
            store=open_workspace(options.workspace,action=="init")
            rid,result=dispatch(store,req,action)
        return {"format":FORMAT,"action":action,"status":"Accepted","revision":rid,"result":result,"diagnostics":[]}
    except (Fault,cli.Diagnostic,ProfileError,ValueError,KeyError,TypeError,IndexError,OSError,RecursionError) as exc:
        code=exc.code if isinstance(exc,Fault) else "ValidationFailed" if isinstance(exc,(cli.Diagnostic,ProfileError)) and action else "InvalidRequest"
        diag={"code":code,"stage":getattr(exc,"stage","interface"),"reason":getattr(exc,"detail",str(exc)),
              **getattr(exc,"context",{})}
        detail=getattr(exc,"detail",None)
        if detail is not None and detail!=diag["reason"]:
            diag["detail"]=detail
        if isinstance(detail,dict) and "diagnostics" in detail:
            diag["compilerDiagnostics"]=detail["diagnostics"]
        if isinstance(exc,(cli.Diagnostic,ProfileError)):
            diag["compilerDiagnostics"]=[cli.diagnostic_record(exc)]
        diag["causeID"]=identity("diagnostic",[code,diag["stage"],diag.get("definition"),diag.get("element"),diag["reason"]])
        try:
            active=head(store) if store else None
        except Fault:
            active=None
        return {"format":FORMAT,"action":action,"status":"Rejected","revision":active,
                "published":False,"diagnostics":[diag]}


if __name__=="__main__":
    report=main()
    print(json.dumps(report,ensure_ascii=False,sort_keys=True))
    sys.exit(0 if report["status"]=="Accepted" else 1)
