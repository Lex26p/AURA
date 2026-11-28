"""Refine physical units that a real native build found too large. Source revisions stay pinned."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from time import perf_counter

from native.stage2 import build, identity
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire


SELECTOR="balanced-definitions/1"


def selector_hash():
    from native.stage2 import refinement
    return sha(bounded(Path(refinement.__file__)))


def children(projects, units, i):
    from native.stage2.refinement import split_unit
    result=split_unit(projects,units[i],SELECTOR)
    check(len(result)==2 and [f for u in result for f in u[4]]==units[i][4],"SnapshotMismatch",
          "every canonical definition belongs to exactly one physical child")
    check(all(u[:3]==units[i][:3] and len(u[3])<len(units[i][3]) for u in result),
          "SnapshotMismatch","physical reduction preserves component and owner")
    return [((i+1)*1000+j,u) for j,u in enumerate(result)]


def physical_units(doc,projects,units,partition):
    check(partition["format"]=="AURA.CompilerPhysicalPartition/1" and partition["selector"]==SELECTOR and
          partition["selectorSHA256"]==selector_hash() and partition["sourceGitRevision"]==doc["gitRevision"] and
          partition["sourceSnapshotID"]==doc["snapshotID"] and partition["producer"]==doc["compiler"] and
          partition["partitionID"]==sha(wire({k:v for k,v in partition.items() if k!="partitionID"})),
          "ProvenanceMismatch","physical partition plan")
    rows={r["parent"]:r for r in partition["replacements"]}
    check(len(rows)==len(partition["replacements"]) and set(rows)<=set(range(len(units))),
          "ProvenanceMismatch","parent unit set")
    result=[]
    for i,t in enumerate(units):
        if i not in rows:
            result.append((i,t))
            continue
        row=rows[i]
        pairs=children(projects,units,i)
        check(row["original"]==sha(t[3]) and row["children"]==[describe(n,u) for n,u in pairs] and
              row["failure"]["status"]=="Unknown","SnapshotMismatch","parent, exports and new contracts")
        result.extend(pairs)
    return sorted(result)


def describe(index,task):
    group,pid,owner,raw,exports,imports=task
    return {"unit":index,"source":sha(raw),"bytes":len(raw),"project":pid,"owner":owner,"component":group,
            "exports":exports,"imports":imports}


def prepare(executable,snapshot_dir,failed_dirs,indices,output):
    producer=identity.compiler_release(executable)
    doc,projects,_,_,units=build.snapshot(snapshot_dir,producer)
    rows=[]
    for i in sorted(set(indices)):
        check(0<=i<len(units),"InvalidConfiguration","physical parent index")
        failures=[]
        for failed in failed_dirs:
            path=failed/"objects"/f"{i:03d}"/"driver.json"
            if not path.is_file():
                continue
            rep=parse(bounded(path))
            if rep.get("status")=="Unknown" and any(d.get("code") in ("ResourceLimit","ResourceLimitExceeded")
                                                     for d in rep.get("diagnostics",[])):
                check(rep.get("compiler")==producer and rep.get("revision")==parse(units[i][3])["revisionID"],
                      "ProvenanceMismatch","native failed project identity")
                failures.append({k:rep[k] for k in ("status","mode","stages","lastAccepted","diagnostics","revision","root")})
        check(failures,"MissingEvidence","partition changes require a native resource refusal "+str(i))
        pairs=children(projects,units,i)
        rows.append({"parent":i,"original":sha(units[i][3]),"children":[describe(n,t) for n,t in pairs],
                     "failure":failures[0]})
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
            inputs[child["unit"]]=out/"refinements"/f"{row['parent']:03d}-{j}.cj1"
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
    p.add_argument("--failures",type=Path,nargs="+")
    p.add_argument("--output",type=Path)
    p.add_argument("--graph-proof",type=Path,default=Path("evidence/bootstrap/w8.10/native-mod1.json"))
    p.add_argument("--jobs",type=int,default=4)
    p.add_argument("--timeout",type=int,default=21600)
    p.add_argument("--children-only",action="store_true")
    a=p.parse_args()
    if a.prepare and a.failures:
        prepare(a.compiler,a.snapshot,a.failures,a.prepare,a.partition)
    elif a.output:
        finish(a.compiler,a.output,a.snapshot,a.partition,a.graph_proof,a.jobs,a.timeout,a.children_only)
    else:
        p.error("supply --prepare INDICES --failures DIR or --output DIR")
