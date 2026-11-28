"""Refine physical units that a real native build found too large. Source revisions stay pinned."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from time import perf_counter

from native.stage2 import build, identity
from w5.publish import atomic
from w5.support import ROOT, bounded, check, parse, sha, wire


SELECTOR="balanced-definitions/1"


def selector_hash():
    from native.stage2 import refinement
    return sha(bounded(Path(refinement.__file__)))


def child_file(row,ordinal):
    infix="-isolate" if row.get("rule",{}).get("name")=="isolate-definition/1" else ""
    return f"{row['parent']:03d}{infix}-{ordinal}.cj1"


def children(projects, parent, i, rule=None, graph_changes=None):
    from native.stage2.refinement import split_unit
    if not rule:
        result=split_unit(projects,parent,SELECTOR)
    elif rule["name"]=="isolate-definition/1":
        from native.stage2 import isolation
        check(rule["selectorSHA256"]==sha(bounded(isolation.__file__)),"SnapshotMismatch","definition selector")
        result=isolation.split(projects,parent,rule["definition"])
    elif rule["name"]=="native-tail/1":
        from native.stage2 import native_fragment
        check(rule["checkerSHA256"]==sha(bounded(native_fragment.__file__)),"SnapshotMismatch","fragment verifier")
        path=(ROOT/rule["ticketFile"]).resolve()
        check(path.is_relative_to(ROOT) and sha(bounded(path))==rule["ticketFileSHA256"],
              "ProvenanceMismatch","published native selector ticket")
        ticket=parse(bounded(path))
        check(ticket["validationID"]==rule["validationID"]==sha(wire({k:v for k,v in ticket.items() if k!="validationID"})),
              "ProvenanceMismatch","native planner receipt seal")
        result,definitions,proof=native_fragment.admitted(projects,parent,ticket)
        check(len(result)==2 and len(definitions)==2 and [r["id"] for r in definitions]==
              [name for t in result for name in t[4]] and parent[4]==result[0][4] and
              all(t[:3]==parent[:3] for t in result),"ProvenanceMismatch","physical fragment exports")
        if graph_changes is not None:
            graph_changes.append((parent[0],parent[4][0],definitions,proof))
        return [((i+1)*1000+j,u) for j,u in enumerate(result)]
    else:
        raise ValueError("unregistered physical selector")
    check(len(result)>=2 and [f for u in result for f in u[4]]==parent[4],"SnapshotMismatch",
          "every canonical definition belongs to exactly one physical child")
    check(all(u[:3]==parent[:3] and len(u[3])<len(parent[3]) for u in result),
          "SnapshotMismatch","physical reduction preserves component and owner")
    return [((i+1)*1000+j,u) for j,u in enumerate(result)]


def physical_units(doc,projects,units,partition,graph_changes=None):
    check(partition["format"]=="AURA.CompilerPhysicalPartition/1" and partition["selector"]==SELECTOR and
          partition["selectorSHA256"]==selector_hash() and partition["sourceGitRevision"]==doc["gitRevision"] and
          partition["sourceSnapshotID"]==doc["snapshotID"] and partition["producer"]==doc["compiler"] and
          partition["partitionID"]==sha(wire({k:v for k,v in partition.items() if k!="partitionID"})),
          "ProvenanceMismatch","physical partition plan")
    rows={r["parent"]:r for r in partition["replacements"]}
    check(len(rows)==len(partition["replacements"]),"ProvenanceMismatch","unique physical parents")
    remaining=dict(enumerate(units))
    for i,row in sorted(rows.items()):
        check(i in remaining,"ProvenanceMismatch","parent selected in the immutable partition tree")
        t=remaining.pop(i)
        rule=row.get("rule",{})
        if rule.get("name")=="native-tail/1":
            ticket=parse(bounded(ROOT/rule["ticketFile"]))
            check(ticket["producer"]==doc["compiler"] and ticket["sourceSnapshotID"]==doc["snapshotID"] and
                  ticket["parentSource"]==doc["files"]["unit-076.cj1"],"ProvenanceMismatch","native selector input")
            check(row["failure"]["status"]=="DerivedResourceBound" and row["failure"]["parent"] in rows and
                  rows[row["failure"]["parent"]]["failure"]["status"]=="Unknown",
                  "ProvenanceMismatch","original native refusal")
            proof=ROOT/row["failure"]["proofFile"]
            check(proof.resolve().is_relative_to(ROOT) and sha(bounded(proof))==row["failure"]["proofSHA256"],
                  "ProvenanceMismatch","indivisible source bound")
            measured=parse(bounded(proof))
            control=measured["stage0Control"]
            check(measured["sourceHash"]==ticket["parentSource"] and
                  control["functionID"]==[t[1],t[2],t[4][0]] and control["exit"]==0 and
                  control["totalEnqueued"]>measured["nativeQueue"]["capacity"] and
                  measured["campaigns"]["stage2"]["driver"]["status"]=="Unknown",
                  "ProvenanceMismatch","control measurement and actual native queue limit")
        else:
            check(row["failure"]["status"]=="Unknown","ProvenanceMismatch","native refusal")
        pairs=children(projects,t,i,rule,graph_changes)
        check(row["original"]==sha(t[3]) and row["children"]==[describe(n,u) for n,u in pairs],
              "SnapshotMismatch","parent, exports and new contracts")
        check(all(n not in remaining for n,_ in pairs),"ProvenanceMismatch","unique physical leaf ID")
        remaining.update(pairs)
    return sorted(remaining.items())


def describe(index,task):
    group,pid,owner,raw,exports,imports=task
    return {"unit":index,"source":sha(raw),"bytes":len(raw),"project":pid,"owner":owner,"component":group,
            "exports":exports,"imports":imports}


def prepare(executable,snapshot_dir,failed_dirs,indices,output,*,isolated=None,tail=None,ticket_file=None,bound_file=None):
    producer=identity.compiler_release(executable)
    doc,projects,_,_,units=build.snapshot(snapshot_dir,producer)
    rows=[]
    available=dict(enumerate(units))
    for i in sorted(set(indices)):
        check(i in available,"InvalidConfiguration","physical parent index")
        parent=available.pop(i)
        failures=[]
        rule={}
        if isolated and i in isolated:
            from native.stage2 import isolation
            rule={"name":isolation.SELECTOR,"definition":isolated[i],"selectorSHA256":sha(bounded(isolation.__file__))}
        if i==tail:
            from native.stage2 import native_fragment
            path=Path(ticket_file).resolve()
            proof=Path(bound_file).resolve()
            ticket=parse(bounded(path))
            rule={"name":"native-tail/1","checkerSHA256":sha(bounded(native_fragment.__file__)),
                  "ticketFile":path.relative_to(ROOT).as_posix(),"ticketFileSHA256":sha(bounded(path)),
                  "validationID":ticket["validationID"]}
            observed={"status":"DerivedResourceBound","parent":i//1000-1,
                      "proofFile":proof.relative_to(ROOT).as_posix(),"proofSHA256":sha(bounded(proof))}
            failures.append(observed)
        for failed in failed_dirs:
            path=failed/"objects"/f"{i:03d}"/"driver.json"
            if not path.is_file():
                continue
            rep=parse(bounded(path))
            if rep.get("status")=="Unknown" and any(d.get("code") in ("ResourceLimit","ResourceLimitExceeded")
                                                     for d in rep.get("diagnostics",[])):
                rejected_source=parse(parent[3])
                fields=("status","mode","stages","lastAccepted","diagnostics")
                observed={k:rep[k] for k in fields}
                if "compiler" in rep:
                    check(rep["compiler"]==producer and rep["revision"]==rejected_source["revisionID"] and
                          rep["root"]==rejected_source["revision"]["root"],"ProvenanceMismatch","failed native input")
                    observed.update(revision=rep["revision"],root=rep["root"])
                else:
                    # The ELF can outlive its adapter's reporting grace. Its compact timeout
                    # response supplies stages; the observer binds that response to execve.
                    process=parse(bounded(path.with_name("process.json")))
                    cmd=process["command"]
                    check(process["returncode"]==2 and process["producer"]==producer and rep["mode"]=="stage1"
                          and len(cmd)==6 and cmd[1]=="build" and cmd[3]=="--output" and cmd[5]=="--clean"
                          and Path(cmd[4]).resolve()==(path.parent/"unit").resolve() and bounded(cmd[2])==parent[3]
                          and sha(bounded(cmd[0]))==producer["artifactHash"],"ProvenanceMismatch","observed native timeout")
                    observed.update(observerBoundInput=sha(parent[3]),observerBoundProducer=producer["artifactHash"])
                failures.append(observed)
        check(failures,"MissingEvidence","partition changes require a native resource refusal "+str(i))
        pairs=children(projects,parent,i,rule)
        available.update(pairs)
        item={"parent":i,"original":sha(parent[3]),"children":[describe(n,t) for n,t in pairs],
              "failure":next((f for f in failures if "revision" in f),failures[0])}
        if rule:
            item["rule"]=rule
        rows.append(item)
    partition={"format":"AURA.CompilerPhysicalPartition/1","selector":SELECTOR,"selectorSHA256":selector_hash(),
               "sourceSnapshotID":doc["snapshotID"],
               "sourceGitRevision":doc["gitRevision"],"producer":producer,"originalUnitCount":len(units),"replacements":rows}
    partition["partitionID"]=sha(wire(partition))
    physical_units(doc,projects,units,partition)
    build.fixed(output,wire(partition))
    return partition


def finish(executable,out,snapshot_dir,partition_path,graph_path,jobs,timeout,children_only):
    executable,out,snapshot_dir=[Path(p).resolve() for p in (executable,out,snapshot_dir)]
    producer=identity.compiler_release(executable)
    campaign=parse(bounded(out/"campaign.json"))
    check(campaign["producer"]==producer,"ProvenanceMismatch","same Stage 1 producer as original units")
    doc,projects,root,providers,original=build.snapshot(snapshot_dir,producer)
    check(campaign["sourceSnapshotID"]==doc["snapshotID"],"SnapshotMismatch","same campaign")
    partition=parse(bounded(partition_path))
    selected=physical_units(doc,projects,original,partition)
    started=perf_counter()
    inputs={}
    for row in partition["replacements"]:
        for j,child in enumerate(row["children"]):
            inputs[child["unit"]]=out/"refinements"/child_file(row,j)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending=[]
        for i,task in selected:
            if i in inputs:
                inputs[i].parent.mkdir(parents=True,exist_ok=True)
                build.fixed(inputs[i],task[3])
                pending.append(pool.submit(build.compile_unit,i,task,out/"objects"/f"{i:03d}",executable,producer,
                                           inputs[i],timeout))
        for f in as_completed(pending):
            f.result()
    if children_only:
        return
    rows=[]
    for i,t in selected:
        folder=out/"objects"/f"{i:03d}"
        row=parse(bounded(folder/"receipt.json"))
        check(row["unit"]==i and row["source"]==sha(t[3]) and row["producer"]==producer["buildID"],
              "ProvenanceMismatch","collected physical unit "+str(i))
        # link() reopens the native W5 evidence and verifies the actual ET_REL before publication.
        rows.append(row)
    proof_raw,proof=build.graph_receipt(graph_path,producer,root)
    build.fixed(out/"mod1.json",proof_raw)
    origin=parse(bounded(executable.with_name(executable.name+".manifest.json")))
    # Source snapshot pinning and original workers predate this second command.
    # Measure wall time from the on-disk campaign marker to the final accepted unit.
    latest=max((out/"objects"/f"{i:03d}"/"receipt.json").stat().st_mtime for i,_ in selected)
    elapsed=max(0,(latest-(out/"campaign.json").stat().st_mtime)*1000)
    result=build.plan(projects,root,origin["stage0Inputs"],rows,round(elapsed,2),providers=providers)
    result.update(producer=producer,sourceSnapshotID=doc["snapshotID"],sourceProfile=doc["profile"],
                  gitRevision=doc["gitRevision"],mod1ValidationID=proof,mod1Receipt=sha(proof_raw),
                  physicalPartition=partition)
    atomic(out/"objects.json",wire(result))
    build.link(out,2,snapshot_dir=snapshot_dir)
    print("Verified",len(original),"original units;",len(rows),"physical ET_REL;",
          round(perf_counter()-started,1),"s refinement and finalization",flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",required=True,type=Path)
    p.add_argument("--snapshot",required=True,type=Path)
    p.add_argument("--partition",required=True,type=Path)
    p.add_argument("--prepare",type=int,nargs="+")
    p.add_argument("--isolate",action="append",default=[],metavar="INDEX=DEF")
    p.add_argument("--tail",type=int)
    p.add_argument("--ticket",type=Path)
    p.add_argument("--bound-proof",type=Path)
    p.add_argument("--failures",type=Path,nargs="+")
    p.add_argument("--output",type=Path)
    p.add_argument("--graph-proof",type=Path,default=Path("evidence/bootstrap/w8.10/native-mod1.json"))
    p.add_argument("--jobs",type=int,default=4)
    p.add_argument("--timeout",type=int,default=21600)
    p.add_argument("--children-only",action="store_true")
    a=p.parse_args()
    if a.prepare and a.failures:
        choices={int(k):v for k,v in (s.split("=",1) for s in a.isolate)}
        prepare(a.compiler,a.snapshot,a.failures,a.prepare,a.partition,isolated=choices,tail=a.tail,
                ticket_file=a.ticket,bound_file=a.bound_proof)
    elif a.output:
        finish(a.compiler,a.output,a.snapshot,a.partition,a.graph_proof,a.jobs,a.timeout,a.children_only)
    else:
        p.error("supply --prepare INDICES --failures DIR or --output DIR")
