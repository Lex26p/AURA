"""Bind fresh Stage 0 objects and the registered Linux host into one Stage 1 ELF."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.stage1.build import tasks
from native.stage1.identity import platform_inputs, validation_id
from native.stage1.project import HERE, SOURCES, graph, header, load, unit_symbol
from w1.frontend import Structure, bind_bodies
from w4.isa import function_symbol
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire


def verify_graph(projects,root,providers):
    packages = {p["revisionID"]:p for p in [root,*providers.values()]}
    structure = Structure(packages)
    bind_bodies(structure)
    modules = [[owner,m] for owner,m in structure.order]
    return {"format":"Mod/1","root":root["revision"]["root"],"modules":modules,
            "imports":structure.edges,"bindingCount":len(structure.edges),
            "definitions":sum(len(defs) for defs in structure.defs.values())}


def checked_objects(out,plan,projects,root):
    expected = tasks(projects,root)
    check(len(expected)==len(plan["units"]),"BuildIdentity","complete compilation units")
    allowed={plan["stage0BuildID"]}
    base=plan["stage0Inputs"]
    if "reserve" in base["bootstrap"]:
        original={**base,"bootstrap":{k:v for k,v in base["bootstrap"].items() if k!="reserve"}}
        origin=sha(wire(original))
        check(base["bootstrap"]["reserve"]["baseStage0BuildID"]==origin,"BuildIdentity","prior Stage 0 key")
        allowed.add(origin)
    objects,aliases,symbols=[],{},{}
    for index,((group,pid,owner,raw,exports,imports),row) in enumerate(zip(expected,plan["units"],strict=True)):
        check((row["component"],row["project"],row["unit"],row["exports"],row["imports"])==
              (group,pid,index,exports,imports) and row["source"]==sha(raw) and row["stage0"] in allowed,
              "BuildIdentity","unit provenance "+str(index))
        obj = out/"objects"/f"{index:03d}"/"impl.o"
        check(sha(bounded(obj))==row["object"],"BuildIdentity",str(obj))
        objects.append(obj)
        for n in imports:
            if group=="compiler" and "." in n:
                component,definition = n.split(".",1)
                target = unit_symbol(projects[component][1]["project"]["id"],definition)
            else:
                target = unit_symbol(pid,n)
            aliases[function_symbol([pid,"links",n])] = target
        if group=="integer":
            symbols[group] = {"parse":function_symbol([pid,"token","parse"])}
        else:
            mapping = symbols.setdefault(group,{})
            check(not (set(exports)&mapping.keys()),"BuildIdentity","multiple definitions in "+group)
            mapping.update({n:unit_symbol(pid,n) for n in exports})
    for group,(_,p) in projects.items():
        if group!="integer":
            check(set(symbols[group]) == {f["id"] for f in p["modules"][0]["definitions"]},
                  "BuildIdentity","missing definition in "+group)
    return objects,aliases,symbols


def verify_producers(plan,projects,providers):
    check(set(plan["components"])==set(projects),"BuildIdentity","compiler source closure")
    for name,(raw,project) in projects.items():
        component=plan["components"][name]
        check(component["sourceHash"]==sha(raw) and component["sourceRevision"]==project["revisionID"]
              and component["root"]==project["revision"]["root"]
              and component["providerRevision"]==providers[name]["revisionID"],
              "BuildIdentity",name+" registered source and interface")
    config=plan["stage0Inputs"]["bootstrap"].get("nativeTools",{})
    strict=config.get("mode")=="strict-native"
    for unit in plan["units"]:
        stages=unit["stages"]
        check(set(stages)=={"frontend","semantic","oir","mir","backend"},"BuildIdentity","stage coverage")
        for stage in stages.values():
            if strict:
                check(stage.get("implementation")=="native" and stage.get("profile")=="stage0-compiler-units",
                      "BuildIdentity","strict native producer")
            elif "reserve" in plan["stage0Inputs"]["bootstrap"] and unit["stage0"]==plan["stage0BuildID"]:
                check(stage=={"implementation":"bootstrap","selection":"explicit-reserve"},
                      "BuildIdentity","explicit reserve producer")
            else:
                check(stage.get("implementation")=="native" or (stage.get("implementation")=="bootstrap"
                      and stage.get("nativeDiagnostic",{}).get("code") in ("ResourceLimit","ResourceLimitExceeded")),
                      "BuildIdentity","unattributed compiler stage")
        if "frontendCorpus" in config:
            admission=stages["frontend"]["admission"]
            check(admission["source"]==unit["source"] and admission["index"]==config["frontendCorpus"]["index"]
                  and admission["tool"]==config["frontendCorpus"]["tool"],"BuildIdentity","frontend admission pin")


def run(cmd):
    return subprocess.run(cmd,capture_output=True,check=True,env={**os.environ,"LC_ALL":"C","SOURCE_DATE_EPOCH":"0"}).stdout


def linked_symbols(exe, groups, aliases):
    addresses = {row[2]:int(row[0],16) for line in run(["nm","--defined-only",exe]).decode().splitlines()
                 if len(row:=line.split())==3 and re.fullmatch("[0-9a-f]+",row[0])}
    for source,target in aliases.items():
        check(addresses[source]==addresses[target],"ELFLinkEvidence",source)
    for group,names in groups.items():
        check(all(s in addresses for s in names.values()),"ELFLinkEvidence",group)
    return {name:len(rows) for name,rows in groups.items()}


def check_hosted_elf(image,raw):
    """Stage 1 itself has Linux argv, pipes and libc. W5's application profile is static."""
    from w5.elf import HEADER, PH
    _,kind,machine,version,entry,po,_,flags,_,stride,count,*_ = HEADER.unpack_from(raw)
    check(raw.startswith(b"\x7fELF\x02\x01") and (kind,machine,version,flags)==(2,62,1,0)
          and stride==PH.size and 0<count<=64 and po+stride*count<=len(raw),
          "ELFProfile","Linux x86-64 executable")
    entry_segments=0
    interp=[]
    stack=[]
    for n in range(count):
        typ,perms,off,va,_,size,mem,_ = PH.unpack_from(raw,po+n*stride)
        check(off+size<=len(raw),"ELFProfile","segment bounds")
        if typ==1:
            check(size<=mem and perms&3!=3,"ELFProfile","load segment permissions")
            entry_segments+=int(va<=entry<va+size and bool(perms&1))
        elif typ==3:
            interp.append(raw[off:off+size].rstrip(b"\0").decode("ascii"))
        elif typ==0x6474e551:
            stack.append(perms)
    check(entry_segments==1 and stack==[6] and len(interp)==1
          and Path(interp[0]).name=="ld-linux-x86-64.so.2","ELFProfile","entry, loader and GNU_STACK")
    dynamic=run(["readelf","--wide","--dynamic",image]).decode()
    needed=re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",dynamic)
    check(needed==["libc.so.6"] and "(TEXTREL)" not in dynamic,"ELFProfile","registered native dependencies")
    return {"class":"ELF64","machine":"EM_X86_64","type":"ET_EXEC","entry":entry,
            "interpreter":interp[0],"needed":needed,"executableStack":False}


def whole_stack(image,projects,root,symbols):
    from native.semantic.link_check import check_stack
    definitions,dependencies = {},{}
    for group,mapping in symbols.items():
        if group=="integer":
            module = next(m for m in projects[group][1]["modules"] if m["id"]=="token")
        elif group=="compiler":
            module = root["modules"][0]
        else:
            module = projects[group][1]["modules"][0]
        for f in module["definitions"]:
            name = f["id"]
            if f["kind"]!="function" or name not in mapping:
                continue
            caller = group+"/"+name
            definitions[caller] = mapping[name]
            edges = set()
            for b in f["body"]["blocks"]:
                for op in b["operations"]:
                    if op["op"]!="call":
                        continue
                    arg=op["args"][0]
                    if "local" in arg:
                        edges.add(group+"/"+arg["local"])
                    else:
                        component,fn=arg["binding"].split(".",1)
                        edges.add(component+"/"+fn)
            dependencies[caller] = edges
    return check_stack(image,definitions,dependencies)


def link(out):
    from native.stage1.identity import stage1_build_id
    start = perf_counter()
    plan = parse(bounded(out/"objects.json"))
    projects,root,providers = load()
    check(plan["root"]==root["revision"]["root"] and plan["revision"]==root["revisionID"]
          and plan["stage0BuildID"]==sha(wire(plan["stage0Inputs"])),"BuildIdentity","source selection")
    verify_producers(plan,projects,providers)
    frontend = verify_graph(projects,root,providers)
    objects,aliases,symbols = checked_objects(out,plan,projects,root)
    check((out/"symbols.h").read_bytes()==header(projects,root),"BuildIdentity","host ABI")
    platform_files=platform_inputs()
    host_inputs={p.relative_to(ROOT).as_posix():sha(bounded(p))
                 for p in [HERE/"host.c",HERE/"host.h",HERE/"codec.c",HERE/"codec.h",HERE/"link.py"]}
    cc=shutil.which("gcc",path=os.defpath)
    if not cc:
        raise ValueError("missing gcc for registered Linux platform adapter")
    flags=["-std=c11","-O2","-D_GNU_SOURCE","-Wall","-Wextra","-Werror","-fno-pie","-march=x86-64",
           "-fno-ident","-fno-asynchronous-unwind-tables",'-DAURA_INSTALL_ROOT="'+str(ROOT)+'"']
    link_args=["-no-pie","-Wl,-z,noexecstack,-z,relro,-z,now,--no-undefined,--build-id=none,--export-dynamic-symbol=aura_f_*",
               *["-Wl,--defsym="+alias+"="+target for alias,target in sorted(aliases.items())]]
    with TemporaryDirectory(prefix="aura-stage1-link-") as tmp:
        private=Path(tmp)
        host_objects=[]
        for name in ("host","codec"):
            obj=private/(name+".o")
            run([cc,*flags,"-I",HERE,"-I",out,"-c",HERE/(name+".c"),"-o",obj])
            host_objects.append(obj)
        result={k:v for k,v in plan.items() if k not in ("compileMs","units")}
        component_hashes={name:sha(wire([record["sourceHash"],record["providerRevision"],
                          [r["object"] for r in plan["units"] if r["component"]==name]]))
                          for name,record in plan["components"].items()}
        result.update(format="AURA.BuildManifest/1",compilerVersion="Stage1/W8.9",
                      targetProfile="linux-x64/1",abi="linux-sysv-amd64.aura/1",isa="x86-64",
                      sourceRevision=plan["revision"],snapshotRoot=plan["root"],
                      componentIDs={n:r["project"] for n,r in plan["components"].items()},
                      componentHashes=component_hashes,frontendVersion=component_hashes["frontend"],
                      semanticCoreVersion=component_hashes["semantic"],backendVersion=component_hashes["backend"],
                      oirVersion=component_hashes["backend"],mirVersion=component_hashes["backend"],
                      driverVersion=component_hashes["driver"],
                      sourceGraph=frontend,targetMachine=platform.machine(),
                      platformInputs=platform_files,hostSources=host_inputs,
                      toolchainVersions=plan["stage0Inputs"]["toolchain"],adapterCompiler={
                          "sha256":sha(bounded(cc)),"version":run([cc,"--version"]).decode().splitlines()[0]},
                      hostFlags=flags,linkFlags=link_args[:2],hostObjects={p.name:sha(bounded(p)) for p in host_objects},
                      compilerUnits=[{k:v for k,v in r.items() if k not in ("elapsedMs","peakKiB")} for r in plan["units"]],
                      objectHashes={f"unit{r['unit']:03d}":r["object"] for r in plan["units"]},
                      linkedAliases=aliases)
        result["buildID"]=stage1_build_id(result)
        label = "AURA.STAGE1.BUILD="+result["buildID"]
        note = private/"build-id.s"
        note.write_text('.section .rodata.aura,"a",@progbits\n.asciz "'+label+
                        '"\n.section .note.GNU-stack,"",@progbits\n',encoding="ascii")
        note_obj = private/"build-id.o"
        run(["as","--64","--fatal-warnings","-o",note_obj,note])
        image=private/"aura-stage1"
        run([cc,*link_args,"-o",image,*host_objects,note_obj,*objects])
        raw=bounded(image)
        elf_check=check_hosted_elf(image,raw)
        check(raw.count(label.encode()+b"\0")==1,"BuildIdentity","embedded Stage 1 build ID")
        result.update(linkedDefinitions=linked_symbols(image,symbols,aliases),
                      stackProof=whole_stack(image,projects,root,symbols),artifactHash=sha(raw),elfBytes=len(raw))
        check(stage1_build_id(result)==result["buildID"],"BuildIdentity","link result")
        result["validationID"]=validation_id(result)
        atomic(out/"aura-stage1",raw,0o755)
        atomic(out/"aura-stage1.manifest.json",wire(result))
        atomic(out/"elf-validation.json",wire({**elf_check,"buildID":result["buildID"],
                                              "artifactHash":result["artifactHash"],"validationID":result["validationID"]}))
        peak = max(row["peakKiB"] for row in plan["units"])
        atomic(out/"timing.json",wire({"compileMs":plan["compileMs"],"linkMs":round(1000*(perf_counter()-start),2),
                                      "peakCompilerWorkerKiB":peak,"elfBytes":len(raw),
                                      "phases":dict(Counter((s+":"+v["implementation"]) for u in plan["units"]
                                                              for s,v in u["stages"].items()))}))
        print("Linked",len(objects),"AURA objects",sha(raw),len(raw),flush=True)
        return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        link(args.output.resolve())
    except subprocess.CalledProcessError as err:
        print(err.stderr.decode(errors="replace"),file=sys.stderr)
        raise
