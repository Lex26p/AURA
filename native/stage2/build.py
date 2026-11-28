"""Build the hosted self-compiler from individually attested canonical units."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from native.stage1 import link as checked_link
from native.stage1.project import unit_symbol
from native.stage2 import host, identity, profile
from w4.isa import function_symbol
from w5.publish import atomic, locations
from w5.support import ROOT, Fault, bounded, check, parse, sha, toolchain, wire


IR = ("sirHash","oirHash","mirHash","assemblyHash")


def fixed(path, raw):
    """A campaign may reopen an existing pin only when it still supplies these exact bytes."""
    if path.exists():
        check(bounded(path)==raw,"SnapshotMismatch",str(path))
    else:
        atomic(path,raw)


def snapshot(folder, compiler, *, git_revision=None):
    """Retain the selected source closure. Independent runs can reopen it without reselecting."""
    folder.mkdir(parents=True,exist_ok=True)
    marker=folder/"snapshot.json"
    if not marker.exists():
        projects,root,providers=profile.load()
        units=profile.tasks(projects,root)
        files={}
        def save(name,raw):
            fixed(folder/name,raw)
            files[name]=sha(raw)
        save("root.cj1",wire(root))
        for group,(raw,_) in projects.items():
            save(f"source-{group}.cj1",raw)
            save(f"view-{group}.cj1",wire(providers[group]))
        rows=[]
        for i,(group,pid,owner,raw,exports,imports) in enumerate(units):
            name=f"unit-{i:03d}.cj1"
            save(name,raw)
            rows.append([group,pid,owner,name,exports,imports])
        with TemporaryDirectory(prefix="aura-capture-host-") as tmp:
            capture=Path(tmp)
            profile.write_headers(capture)
            generated=host.build_sources(capture,2)
            for name in [*generated,"symbols.h","capacity.h"]:
                save(name,bounded(capture/name))
        if git_revision is not None:
            check(len(git_revision)==40 and all(c in "0123456789abcdef" for c in git_revision),
                  "SnapshotMismatch","pinned source commit")
        git_selected=checked_link.run(["git","-C",ROOT,"rev-parse","--verify",(git_revision or "HEAD")+"^{commit}"]).decode().strip()
        doc={"format":"AURA.CompilerSourceSnapshot/1","gitRevision":git_selected,
             "project":root["project"]["id"],"revision":root["revisionID"],"root":root["revision"]["root"],
             "compiler":compiler,"groups":list(projects),"units":rows,"files":files,
             "profile":sha(bounded(profile.SELECTOR)),"hostSources":host_inputs()}
        doc["snapshotID"]=sha(wire(doc))
        fixed(marker,wire(doc))
    doc=parse(bounded(marker))
    check(doc["snapshotID"]==sha(wire({k:v for k,v in doc.items() if k!="snapshotID"}))
          and doc["compiler"]==compiler and (doc["revision"],doc["root"])==(compiler["revision"],compiler["root"]),
          "SnapshotMismatch","producer and compiler source revision")
    captured={}
    for name,digest in doc["files"].items():
        check(Path(name).name==name,"SnapshotMismatch","snapshot member")
        captured[name]=bounded(folder/name)
        check(sha(captured[name])==digest,"SnapshotMismatch",name)
    projects={g:(captured[f"source-{g}.cj1"],parse(captured[f"source-{g}.cj1"])) for g in doc["groups"]}
    providers={g:parse(captured[f"view-{g}.cj1"]) for g in projects}
    units=[(g,pid,owner,captured[name],exports,imports) for g,pid,owner,name,exports,imports in doc["units"]]
    return doc,projects,parse(captured["root.cj1"]),providers,units


def host_inputs():
    paths=[host.SOURCE/n for n in ("host.c","host.h","codec.c","codec.h")]
    return {p.relative_to(ROOT).as_posix():sha(bounded(p)) for p in [*paths,Path(host.__file__)]}


def plan(projects, root, producer_inputs, units, compile_ms, *, providers=None):
    if providers is None:
        _,_,providers = profile.load()
    return {
        "project":root["project"]["id"],"compilerID":root["project"]["id"],
        "revision":root["revisionID"],"root":root["revision"]["root"],
        "sourceProfile":sha(bounded(profile.SELECTOR)),
        "stage0Inputs":producer_inputs,"stage0BuildID":sha(wire(producer_inputs)),
        "components":{name:{"sourceHash":sha(raw),"sourceRevision":p["revisionID"],
                            "root":p["revision"]["root"],"providerRevision":providers[name]["revisionID"],
                            "project":p["project"]["id"],"moduleIDs":[m["id"] for m in p["modules"]],
                            "viewModuleIDs":[m["id"] for m in providers[name]["modules"]]}
                      for name,(raw,p) in projects.items()},
        "moduleIDs":[[q["project"]["id"],m["id"]] for q in [root,*providers.values()] for m in q["modules"]],
        "units":sorted(units,key=lambda row:row["unit"]),"compileMs":compile_ms,
    }


def objects_for_link(out, manifest, projects, root, generation,selected):
    check(len(selected)==len(manifest["units"]),"MissingEvidence","all compiler units")
    objects,aliases,symbols=[],{},{}
    for (i,task),row in zip(selected,manifest["units"],strict=True):
        group,pid,owner,raw,exports,imports=task
        folder=out/"objects"/f"{i:03d}"
        check(row==parse(bounded(folder/"receipt.json")) and
              [row[k] for k in ("unit","source","component","project","exports","imports")]==
              [i,sha(raw),group,pid,exports,imports],"BuildIdentity",f"unit {i} provenance")
        obj=folder/"impl.o"
        check(sha(bounded(obj))==row["object"],"BuildIdentity",f"unit {i} ET_REL")
        if generation==2:
            expected=validated_native(folder,task,manifest["producer"],i)
            check(row==expected,"ProvenanceMismatch",f"Stage 1 native W5 evidence {i}")
        else:
            check(row["stage0"]==manifest["stage0BuildID"] and row["owner"]==owner,"ProvenanceMismatch",
                  "Stage 0 producer and module owner")
            origin=row["producer"]
            if origin["kind"]=="Stage0.W5VerifiedObject":
                prior=origin["qualifiedObject"]
                check(sha(wire(prior))==origin["receipt"] and
                      manifest["stage0Inputs"]["qualifiedPriorW5"][group]["receipt"]==origin["componentReceipt"] and
                      all(prior[k]==row[k] for k in ("source","exports","imports","object","buildID")),
                      "ProvenanceMismatch","inherited Stage 0 W5 unit")
            else:
                check(origin["kind"]=="Stage0.W5Build" and set(row["intermediates"])==set(IR),
                      "ProvenanceMismatch","fresh Stage 0 W5 unit")
        objects.append(obj)
        for name in imports:
            target_pid,target_name=pid,name
            if group=="compiler" and "." in name:
                component,target_name=name.split(".",1)
                target_pid=projects[component][1]["project"]["id"]
            alias=function_symbol([pid,"links",name])
            target=unit_symbol(target_pid,target_name)
            check(aliases.setdefault(alias,target)==target,"BuildIdentity","conflicting alias "+name)
        if group=="integer":
            symbols[group]={"parse":function_symbol([pid,"token","parse"])}
        else:
            mapping=symbols.setdefault(group,{})
            check(not (set(exports)&mapping.keys()),"BuildIdentity","duplicate definitions "+group)
            mapping.update({n:unit_symbol(pid,n) for n in exports})
    for group,(_,p) in {**projects,"compiler":(None,root)}.items():
        if group!="integer":
            check(set(symbols[group])=={f["id"] for f in p["modules"][0]["definitions"]},
                  "BuildIdentity","incomplete definition closure "+group)
    return objects,aliases,symbols


def link(out, generation, *, snapshot_dir=None):
    """Link either certified Stage 0 units for Stage 1, or actual Stage 1 W5 units for Stage 2."""
    started=perf_counter()
    out=Path(out).resolve()
    source_plan=parse(bounded(out/"objects.json"))
    graph_changes=[]
    if generation==1:
        projects,root,providers=profile.load()
        selected=list(enumerate(profile.tasks(projects,root)))
    else:
        if snapshot_dir is None:
            snapshot_dir=Path(parse(bounded(out/"campaign.json"))["snapshotDirectory"])
        doc,projects,root,providers,original=snapshot(snapshot_dir,source_plan["producer"])
        if "physicalPartition" in source_plan:
            from native.stage2.retry import physical_units
            selected=physical_units(doc,projects,original,source_plan["physicalPartition"],graph_changes)
        else:
            selected=list(enumerate(original))
        check(source_plan["sourceSnapshotID"]==doc["snapshotID"],"SnapshotMismatch","selected immutable snapshot")
        proof_raw,proof_id=graph_receipt(out/"mod1.json",source_plan["producer"],root)
        check(sha(proof_raw)==source_plan["mod1Receipt"] and proof_id==source_plan["mod1ValidationID"],
              "ProvenanceMismatch","global Mod/1 receipt")
    keys=plan(projects,root,source_plan["stage0Inputs"],[],0,providers=providers)
    if generation==2:
        keys["sourceProfile"]=doc["profile"]
    check(all(v==source_plan.get(k) for k,v in keys.items() if k not in ("units","compileMs")),
          "BuildIdentity","source closure and producer anchor")
    check(generation in (1,2),"BuildIdentity","requested generation")
    # Canonical project hashes above remain those of the frozen sources. For
    # machine verification only, substitute the independently admitted physical
    # definitions so every extra frame and call must match the disassembly.
    physical=dict(projects)
    for group,name,defs,proof in graph_changes:
        raw,p=physical[group]
        m,=p["modules"]
        old=m["definitions"]
        check(sum(f["id"]==name for f in old)==1 and
              not ({f["id"] for f in defs[1:]} & {f["id"] for f in old}),
              "ProvenanceMismatch","physical helper identity")
        rows=[d for f in old for d in (defs if f["id"]==name else [f])]
        physical[group]=(raw,{**p,"modules":[{**m,"definitions":rows}]})
    objects,aliases,symbols=objects_for_link(out,source_plan,physical,root,generation,selected)
    if generation==1:
        profile.write_headers(out)
        generated=host.build_sources(out,generation)
        generated.update({n:sha(bounded(out/n)) for n in ("symbols.h","capacity.h")})
        original_host=host_inputs()
    else:
        generated={}
        for n in ("host.c","codec.c","host.h","codec.h","symbols.h","capacity.h"):
            raw=bounded(snapshot_dir/n)
            check(sha(raw)==doc["files"][n],"SnapshotMismatch",n)
            fixed(out/n,raw)
            generated[n]=sha(raw)
        original_host=doc["hostSources"]
    cc=shutil.which("gcc",path=os.defpath)
    check(cc,"ToolIdentity","missing platform C compiler")
    flags=["-std=c11","-D_GNU_SOURCE","-Wall","-Wextra","-Werror","-O2","-fno-pie","-march=x86-64",
           "-fno-ident","-fno-asynchronous-unwind-tables",'-DAURA_INSTALL_ROOT="'+str(ROOT)+'"']
    link_flags=["-no-pie","-Wl,-z,noexecstack,-z,relro,-z,now,--no-undefined,--build-id=none,--export-dynamic-symbol=aura_f_*"]
    version=f"Stage{generation}/W8.10"
    name=f"aura-stage{generation}"
    with TemporaryDirectory(prefix="aura-self-link-") as private:
        tmp=Path(private)
        glue=[]
        for base in ("host","codec"):
            obj=tmp/(base+".o")
            checked_link.run([cc,*flags,"-I",out,"-c",out/(base+".c"),"-o",obj])
            glue.append(obj)
        units=[{k:v for k,v in row.items() if k not in ("elapsedMs","peakKiB")} for row in source_plan["units"]]
        components=source_plan["components"]
        hashes={n:sha(wire([r["sourceHash"],r["providerRevision"],
                            [u["object"] for u in units if u["component"]==n]])) for n,r in components.items()}
        meta={k:v for k,v in source_plan.items() if k not in ("compileMs","units")}
        if graph_changes:
            meta["physicalProofs"]=[proof for _,_,_,proof in graph_changes]
        meta.update(format="AURA.BuildManifest/1",generation=generation,compilerVersion=version,
                    targetProfile="linux-x64/1",abi="linux-sysv-amd64.aura/1",isa="x86-64",
                    sourceRevision=meta["revision"],snapshotRoot=meta["root"],sourceGraph={
                    "format":"Mod/1","locks":root["snapshot"]["locks"],"imports":root["modules"][0]["imports"]},
                    componentIDs={n:r["project"] for n,r in components.items()},componentHashes=hashes,
                    frontendVersion=hashes["frontend"],semanticCoreVersion=hashes["semantic"],
                    backendVersion=hashes["backend"],oirVersion=hashes["backend"],mirVersion=hashes["backend"],
                    driverVersion=hashes["driver"],platformInputs=identity.platform_inputs(),
                    generatedHostSources=generated,hostSources=original_host,
                    toolchainVersions=toolchain(),adapterCompiler={"sha256":sha(bounded(cc)),
                    "version":checked_link.run([cc,"--version"]).decode().splitlines()[0]},
                    hostObjects={p.name:sha(bounded(p)) for p in glue},hostFlags=flags,linkFlags=link_flags,
                    compilerUnits=units,objectHashes={str(r["unit"]):r["object"] for r in units},linkedAliases=aliases)
        meta["buildID"]=identity.build_id(meta)
        label=f"AURA.STAGE{generation}.BUILD="+meta["buildID"]
        note=tmp/"identity.s"
        note.write_text('.section .rodata.aura,"a",@progbits\n.asciz "'+label+
                        '"\n.section .note.GNU-stack,"",@progbits\n',encoding="ascii")
        checked_link.run(["as","--64","--fatal-warnings","-o",tmp/"identity.o",note])
        image=tmp/name
        checked_link.run([cc,*link_flags,*["-Wl,--defsym="+k+"="+v for k,v in sorted(aliases.items())],
                          "-o",image,*glue,tmp/"identity.o",*objects])
        raw=bounded(image)
        elf=checked_link.check_hosted_elf(image,raw)
        check(raw.count(label.encode()+b"\0")==1,"BuildIdentity","embedded compiler identity")
        meta.update(artifactHash=sha(raw),elfBytes=len(raw),linkedDefinitions=checked_link.linked_symbols(image,symbols,aliases),
                    stackProof=checked_link.whole_stack(image,physical,root,symbols))
        check(identity.build_id(meta)==meta["buildID"],"BuildIdentity","prelink identity")
        meta["validationID"]=identity.validation_id(meta)
        atomic(out/name,raw,0o755)
        atomic(out/(name+".manifest.json"),wire(meta))
        actual=identity.compiler_release(out/name)
        measurement={"compileMs":source_plan["compileMs"],"linkMs":round((perf_counter()-started)*1000,2),
                     "elfBytes":len(raw)}
        if generation==2:
            measurement["peakSampledWorkerAndAdapterRSSKiB"]=max(parse(bounded(out/"objects"/f"{r['unit']:03d}"/"process.json"))
                      ["peakSampledProcessAndAdapterRSSKiB"] for r in units)
        atomic(out/"timing.json",wire(measurement))
        atomic(out/"elf-validation.json",wire({**elf,**actual}))
        print("Linked",name,len(units),"units",meta["artifactHash"],flush=True)
        return meta


def validated_native(folder, task, producer, index):
    """Open the exact output of one native invocation, independently bind its source and ET_REL."""
    from native.driver import abi
    from native.driver.toolchain import build_id, validation_id
    from w6.ir import read
    group,pid,owner,raw,exports,imports=task
    output=folder/"unit"
    work,sidecar=locations(output)
    report=parse(bounded(folder/"driver.json"))
    mraw=bounded(sidecar)
    m=parse(mraw)
    check(report["status"]=="Accepted" and report["compiler"]==producer and report["mode"]=="stage1"
          and report["reused"]==[] and report["stages"]==dict.fromkeys(abi.STAGES,"Accepted")
          and report["adapterAudit"]["pythonProducerCalls"]==report["adapterAudit"]["nativeLibraryLoads"]==0,
          "ProvenanceMismatch",f"native process verdict {index}")
    check(mraw==wire(m) and m["compiler"]=="AURA.Stage1/W8.10" and m["components"]=={"stage1":producer} and
          m["buildID"]==build_id(m)==report["buildID"] and m["validationID"]==validation_id(m)==report["validationID"]
          and sha(bounded(output))==m["artifactHash"]==report["artifactHash"],"ProvenanceMismatch","W5 publication")
    captured=parse(raw)
    check(m["project"]==pid and m["revision"]==captured["revisionID"] and m["root"]==captured["revision"]["root"],
          "ProvenanceMismatch","native input revision")
    inputs=bounded(work/"sources.json")
    check(sha(inputs)==m["sourceHash"] and captured in parse(inputs),"ProvenanceMismatch","exact native source")
    unit,=[name for name,module in m["units"].items() if module==[pid,owner]]
    object_file=unit+".o"
    check(object_file in m["objectOrder"] and sha(bounded(work/object_file))==m["objects"][object_file],
          "IntermediateMismatch","emitted module object")
    irbytes={}
    for name in ("module.sir","module.oir","module.mir","module.s"):
        irbytes[name]=bounded(work/name)
        check(sha(irbytes[name])==m["intermediates"][name],"IntermediateMismatch",name)
    for stage in ("sir","oir","mir"):
        read(irbytes,stage,m)
    check(sha(irbytes["module.s"])==m["assemblyHash"],"IntermediateMismatch","assembly")
    return {"unit":index,"component":group,"project":pid,"source":sha(raw),"sourceBytes":len(raw),"exports":exports,
            "imports":imports,"object":m["objects"][object_file],"objectFile":object_file,"buildID":m["buildID"],
            "validationID":m["validationID"],"producer":producer["buildID"],"producerELF":producer["artifactHash"],
            "intermediates":{k:m[k] for k in IR},"inputClosure":m["sourceHash"],"nativeManifest":sha(mraw),
            "driverStages":m["stageResults"],"validated":m["validation"]}


def compile_unit(index, task, folder, executable, producer, input_file, timeout):
    folder.mkdir(parents=True,exist_ok=True)
    receipt=folder/"receipt.json"
    if receipt.exists():
        row=validated_native(folder,task,producer,index)
        check(parse(bounded(receipt))==row and sha(bounded(folder/"impl.o"))==row["object"],
              "ProvenanceMismatch","resumed native unit")
        return row
    check(sha(bounded(input_file))==sha(task[3]),"SnapshotMismatch","just before native invocation")
    cmd=[str(executable),"build",str(input_file),"--output",str(folder/"unit"),"--clean"]
    started=perf_counter()
    print(f"Start unit {index:03d} {task[0]} {len(task[3])} B",flush=True)
    peak=0
    with (folder/"stdout").open("wb") as stdout,(folder/"stderr").open("wb") as stderr:
        proc=subprocess.Popen(cmd,stdout=stdout,stderr=stderr,start_new_session=True,
                              env={**os.environ,"LC_ALL":"C","SOURCE_DATE_EPOCH":"0"})
        try:
            check(os.path.samefile(executable,f"/proc/{proc.pid}/exe"),"ProvenanceMismatch","execve producer identity")
            while proc.poll() is None:
                try:
                    children=Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
                    rss=0
                    for pid in [proc.pid,*children]:
                        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                            if line.startswith("VmRSS:"):
                                rss+=int(line.split()[1])
                    peak=max(peak,rss)
                except FileNotFoundError:
                    pass
                remaining=timeout-(perf_counter()-started)
                if remaining<=0:
                    raise TimeoutError(f"unit {index} exceeded {timeout}s elapsed")
                try:
                    proc.wait(timeout=min(1.0,remaining))
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()
            atomic(folder/"process.json",wire({"pid":proc.pid,"producer":producer,"command":cmd,
                  "returncode":proc.returncode,"elapsedMs":round((perf_counter()-started)*1000,2),
                  "peakSampledProcessAndAdapterRSSKiB":peak}))
    evidence=bounded(folder/"stdout")
    report=parse(evidence)
    atomic(folder/"driver.json",wire(report))
    if proc.returncode!=0 or report["status"]!="Accepted":
        raise Fault("NativeCompilation",{"unit":index,"exit":proc.returncode,"diagnostics":report.get("diagnostics",[])},
                    stage="native",status="Unknown" if report["status"]=="Unknown" else "Rejected")
    row=validated_native(folder,task,producer,index)
    products,_=locations(folder/"unit")
    fixed(folder/"impl.o",bounded(products/row["objectFile"]))
    fixed(receipt,wire(row))
    print(f"Built unit {index:03d} {task[0]} {row['object']}",flush=True)
    return row


def graph_receipt(path, producer, root):
    raw=bounded(path)
    r=parse(raw)
    check(r["status"]=="Accepted" and r["producer"]==producer and
          [r["revision"],r["root"]]==[root["revisionID"],root["revision"]["root"]] and
          r["validationID"]==sha(wire({k:v for k,v in r.items() if k!="validationID"})),
          "ProvenanceMismatch","native global Mod/1 validation")
    return raw,r["validationID"]


def build(executable,out,source_snapshot,graph_proof,jobs,timeout,partition_path=None):
    check(jobs>0 and timeout>0,"InvalidConfiguration","positive jobs and deadline")
    executable,out,source_snapshot=map(lambda p:Path(p).resolve(),(executable,out,source_snapshot))
    out.mkdir(parents=True,exist_ok=True)
    producer=identity.compiler_release(executable)
    check(producer["generation"]==1,"ProvenanceMismatch","self-compiler must be built by Stage 1")
    stage1=parse(bounded(executable.with_name(executable.name+".manifest.json")))
    started=perf_counter()
    partition=parse(bounded(partition_path)) if partition_path else None
    doc,projects,root,providers,units=snapshot(source_snapshot,producer,
            git_revision=partition["sourceGitRevision"] if partition else None)
    fixed(out/"campaign.json",wire({"snapshotDirectory":str(source_snapshot),"sourceSnapshotID":doc["snapshotID"],
                                  "producer":producer,"timeoutS":timeout}))
    files={i:source_snapshot/row[3] for i,row in enumerate(doc["units"])}
    if partition:
        from native.stage2.retry import child_file,physical_units
        selected=dict(physical_units(doc,projects,units,partition))
        for row in partition["replacements"]:
            for j,child in enumerate(row["children"]):
                index=child["unit"]
                if index not in selected:
                    continue
                files[index]=out/"refinements"/child_file(row,j)
                files[index].parent.mkdir(parents=True,exist_ok=True)
                fixed(files[index],selected[index][3])
    else:
        selected=dict(enumerate(units))
    rows,failed=[],[]
    order=sorted(selected,key=lambda i:-len(selected[i][3]))
    # Schedule the two previously measured expensive indivisible definitions early.
    order.sort(key=lambda i:not ({"rErrorTag","valueToken"} & set(selected[i][4])))
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending={pool.submit(compile_unit,i,selected[i],out/"objects"/f"{i:03d}",executable,producer,
                             files[i],timeout):i for i in order}
        for future in as_completed(pending):
            i=pending[future]
            try:
                rows.append(future.result())
            except Exception as exc:
                diagnostic=exc.report() if hasattr(exc,"report") else {"code":type(exc).__name__,"detail":str(exc)}
                failed.append({"unit":i,"diagnostic":diagnostic})
                print("FAILED",i,diagnostic,flush=True)
                atomic(out/"failed.json",wire(sorted(failed,key=lambda r:r["unit"])))
    check(not failed,"NativeCompilation",failed)
    check(identity.compiler_release(executable)==producer,"ProvenanceMismatch","producer changed during build")
    proof_raw,proof_id=graph_receipt(graph_proof,producer,root)
    fixed(out/"mod1.json",proof_raw)
    result=plan(projects,root,stage1["stage0Inputs"],rows,round((perf_counter()-started)*1000,2),providers=providers)
    result.update(producer=producer,sourceSnapshotID=doc["snapshotID"],sourceProfile=doc["profile"],gitRevision=doc["gitRevision"],
                  mod1ValidationID=proof_id,mod1Receipt=sha(proof_raw))
    if partition:
        result["physicalPartition"]=partition
    atomic(out/"objects.json",wire(result))
    return link(out,2,snapshot_dir=source_snapshot)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--generation",type=int,choices=(1,2),default=2)
    parser.add_argument("--link",action="store_true",help="link the complete attested object plan")
    parser.add_argument("--compiler",type=Path)
    parser.add_argument("--snapshot",type=Path,default=Path("build/w8.10/source"))
    parser.add_argument("--graph-proof",type=Path,default=Path("evidence/bootstrap/w8.10/native-mod1.json"))
    parser.add_argument("--partition",type=Path,help="published physical partition of this exact immutable source")
    parser.add_argument("--jobs",type=int,default=5)
    parser.add_argument("--timeout",type=int,default=host.PHASE_SECONDS*8)
    args=parser.parse_args()
    if args.link:
        link(args.output,args.generation)
    else:
        if args.generation!=2 or args.compiler is None:
            parser.error("native build requires --generation 2 and --compiler STAGE1")
        build(args.compiler,args.output,args.snapshot,args.graph_proof,args.jobs,args.timeout,args.partition)


if __name__=="__main__":
    main()
