"""Re-link the pinned O7 objects with the installed GNU toolchain on Linux x86-64."""
import argparse
from collections import Counter
import os
from pathlib import Path
import re
import shutil
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from inputs import BASE, DEST, OUT, ROOT, load, save, sha
from allocation_package import write_archive
from sections import app_symbols, gc_roots, split_assembly


CLIENTS=("q1","q4","q5")
MODES=("base","sections","gc")
LINK=OUT/"link"
SCRIPT=ROOT/"native/core1-compiler/allocation.ld"
ENV={**os.environ,"LC_ALL":"C"}


def command(args,cwd=None):
    return subprocess.run(args,cwd=cwd,capture_output=True,env=ENV,check=True,timeout=90)


def run_link(args,cwd):
    # GNU time forks the command from a small native process. Using Python's
    # direct-child wait4 instead can include the interpreter's pre-exec RSS.
    from time import perf_counter_ns
    start=perf_counter_ns()
    p=subprocess.run(["/usr/bin/time","-f","%M","-o","link.rss",*args],cwd=cwd,
                     stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=ENV,timeout=90)
    wall=perf_counter_ns()-start
    (cwd/"link.stderr").write_bytes(p.stdout)
    if p.returncode:
        raise RuntimeError((cwd/"link.stderr").read_text())
    return {"wallNs":wall,"maxProcessRssKiB":int((cwd/"link.rss").read_text())}


def arguments(link, hosted, roots, *, mapping):
    exe=Path(shutil.which("cc" if hosted else "ld")).resolve(strict=True)
    cmd=[str(exe),*link["ldFlags"]]
    if not hosted:
        cmd+=["-T",str(SCRIPT)]
    extra=[]
    if roots:
        extra+=["--gc-sections",*["--require-defined="+name for name in sorted(roots)]]
        if mapping and hosted:
            extra.append("--print-gc-sections")
    if mapping:
        extra+=["-Map=link.map","--cref"]
        if hosted:
            # collect2 prints the expanded GNU ld command to stderr for -v.
            extra+=["-v"]
    cmd+=["-Wl,"+x for x in extra] if hosted else extra
    return [*cmd,*link["linkOrder"],"-o","program"]


def input_docs(client):
    inp=OUT/"inputs"/client
    ir=inp/"program.build"
    manifest=load(inp/"program.manifest.json")
    if sha(inp/"program")!=manifest["artifactHash"]:
        raise ValueError("archived ELF "+client)
    for name,h in manifest["intermediates"].items():
        if sha(ir/name)!=h:
            raise ValueError("archived intermediate "+client+"/"+name)
    read=lambda name:load(ir/(name+".json"))
    return ir,manifest,read("runtime-link"),read("semantic-plan"),read("native-machine")


def materialize(client,mode):
    ir,manifest,link,plan,machine=input_docs(client)
    target=LINK/client/mode
    target.mkdir(parents=True,exist_ok=True)
    asm=(ir/"structured.s").read_bytes()
    if mode!="base":
        asm,section_map=split_assembly(asm,plan,machine,load(ir/"lowering-map.json"))
    else:
        section_map={n:{"symbol":r["symbol"],"section":r["section"]} for n,r in machine["functions"].items()}
    (target/"structured.s").write_bytes(asm)
    for name in link["linkOrder"]:
        if sha(ir/name)!=link["objectHashes"][name]:
            raise ValueError("object identity "+name)
        if mode=="base" or name!="structured.o":
            shutil.copyfile(ir/name,target/name)
    if mode!="base":
        command(["as","--64","structured.s","-o","structured.o"],target)
    roots=gc_roots(plan,section_map,load(ir/"resolved.cj1"))
    collect=mode in ("gc","gc-retain-unknown")
    if mode=="gc-retain-unknown":
        for item in section_map.values():
            roots.setdefault(item["symbol"],[]).append("retain all machine definitions under current R16")
    run=arguments(link,bool(plan.get("executionModel")),roots if collect else {},mapping=True)
    run_link(run,target)
    if mode=="base" and sha(target/"program")!=manifest["artifactHash"]:
        raise ValueError("map changes archived ELF for "+client)
    names,elf=app_symbols(target/"program",section_map,lambda p:command(["nm","--defined-only",p]).stdout.decode())
    if set(roots)-elf:
        raise ValueError("missing required symbols: "+str(set(roots)-elf))
    if mode!="gc" and set(names)!=set(section_map):
        raise ValueError("missing function before collection")
    raw=(target/"link.map").read_text()
    inventory=map_inventory(raw)
    save(target/"map-inputs.json",inventory)
    log=(target/"link.stderr").read_text()
    discarded=log
    diagnostic_status=None
    if collect and "--fatal-warnings" in link["ldFlags"]:
        # ld.bfd 2.46 treats its own removal notices as fatal warnings.
        # Run the log-only probe separately, retaining all release flags.
        probe=arguments(link,False,roots,mapping=False)
        probe[-1]="notice-probe"
        probe.insert(1,"--print-gc-sections")
        status=subprocess.run(probe,cwd=target,capture_output=True,env=ENV,timeout=90)
        diagnostic_status=status.returncode
        discarded=status.stderr.decode("ascii")
        if status.returncode and (not discarded or any("removing unused section" not in l for l in discarded.splitlines())):
            raise ValueError("unexpected diagnostic link failure: "+discarded)
        probe_image=target/"notice-probe"
        if not status.returncode and sha(probe_image)!=sha(target/"program"):
            raise ValueError("verbose probe changed ELF")
        probe_image.unlink(missing_ok=True)
    (target/"removed.log").write_text("".join(line+"\n" for line in discarded.splitlines() if "removing unused section" in line))
    ld_lines=[line.strip() for line in log.splitlines() if " -o program " in line and "ld" in line]
    return {"elf":sha(target/"program"),"elfBytes":(target/"program").stat().st_size,
            "structuredObject":sha(target/"structured.o"),"objectBytes":(target/"structured.o").stat().st_size,
            "assembly":sha(target/"structured.s"),"manifest":manifest["buildID"],"roots":roots,
            "sections":section_map,"retained":names,"removed":sorted(set(section_map)-set(names)),
            "ldMap":sha(target/"link.map"),"expandedLD":ld_lines,"driverCommand":run,
            "objectOrder":link["linkOrder"],"hostedInputs":link.get("hostedInputs",{}),
            "removedInputSections":len((target/"removed.log").read_text().splitlines()),
            "extraNoticeProbeExit":diagnostic_status,
            "archiveMemberCounts":dict(Counter(row["archive"] for row in inventory["members"])),
            "inputSections":inventory["contributedTotals"],"mapInventory":sha(target/"map-inputs.json")}


def map_inventory(raw):
    # GNU map first gives every extracted archive(member) and the retaining
    # object/symbol, followed by output sections and their input contributors.
    lines=raw.splitlines()
    members=[]
    pending=None
    for line in lines:
        if line.startswith(("Merging program properties","Discarded input sections","Memory Configuration")):
            break
        m=re.match(r"^(\S+\.a)\(([^)]+)\)\s*(.*)",line)
        if m:
            pending={"archive":Path(m[1]).name,"member":m[2]}
            members.append(pending)
            desc=m[3].strip()
            if desc:
                pending["retainedBy"]=desc
                pending=None
        elif pending is not None and line.strip():
            pending["retainedBy"]=line.strip()
            pending=None
    if any("retainedBy" not in row for row in members):
        raise ValueError("incomplete archive extraction chain")
    inputs=[]
    totals={}
    output=None
    context=None
    contribution=re.compile(r"^\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+([^\s]+(?:\.o|\.a\([^)]+\)))(?:\s.*)?$")
    for line in raw.partition("Linker script and memory map")[2].partition("Cross Reference Table")[0].splitlines():
        if line and not line[0].isspace():
            output=line.split()[0] if line.startswith(".") else None
            context=None
        m=re.match(r"^ (\.[^ ]+)\s*(.*)$",line)
        if m:
            context=m[1]
            suffix=m[2]
            if not suffix:
                continue
        else:
            suffix=line
        fields=contribution.fullmatch(suffix) if context and output else None
        if fields:
            address,size,owner=fields.groups()
            count=int(size,16)
            display=Path(owner).name
            group=display.split("(",1)[0]
            inputs.append([output,context,int(address,16),count,display])
            rows=totals.setdefault(group,{"inputSections":0,"inputBytes":0})
            rows["inputSections"]+=1
            rows["inputBytes"]+=count
        context=None
    return {"members":members,"loadObjects":[l.split(" ",1)[1] for l in lines if l.startswith("LOAD ")],
            "inputColumns":["outputSection","inputSection","address","size","owner"],
            "contributions":inputs,"contributedTotals":totals}


def pair_stats(samples):
    return {"median":median(samples),"min":min(samples),"max":max(samples)}


def measure(client,rows):
    ir,_,link,plan,_=input_docs(client)
    hosted=bool(plan.get("executionModel"))
    cases={}
    # Samples are actual links on Linux filesystem with warm input pages,
    # without -Map/--cref/diagnostic stderr. Each produces the recorded ELF.
    with TemporaryDirectory(prefix="aura-o7-link-") as tmp:
        for mode,row in rows.items():
            work=Path(tmp)/mode
            work.mkdir()
            for name in link["linkOrder"]:
                shutil.copyfile(LINK/client/mode/name,work/name)
            cmd=arguments(link,hosted,row["roots"] if mode=="gc" else {},mapping=False)
            cases[mode]=(work,cmd)
        def sample(mode):
            work,cmd=cases[mode]
            cost=run_link(cmd,work)
            if sha(work/"program")!=rows[mode]["elf"]:
                raise ValueError("timed ELF "+client+"/"+mode)
            return {"mode":mode,**cost}
        warmup=[sample(mode) for mode in MODES]
        pairs=[(a,b) for a,b in (("base","base"),("base","base"))]
        for alternate in ("sections","gc"):
            pairs.extend([("base",alternate),(alternate,"base"),("base",alternate),(alternate,"base")])
        raw=[[sample(a),sample(b)] for a,b in pairs]
        delta={}
        for name,group in (("AA",raw[:2]),("sections",raw[2:6]),("gc",raw[6:])):
            differences={}
            for k in ("wallNs","maxProcessRssKiB"):
                values=[]
                for a,b in group:
                    values.append(b[k]-a[k] if a["mode"]=="base" else a[k]-b[k])
                differences[k]=pair_stats(values)
            delta[name]=differences
        return {"cpus":sorted(os.sched_getaffinity(0)),"warmup":warmup,"pairs":raw,
                "differencesAlternateMinusBase":delta,"scope":"Linux temporary files, link driver and children, warm pages, no map; max RSS is largest individual process"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step",choices=("baseline","variants","measure"))
    args=parser.parse_args()
    LINK.mkdir(parents=True,exist_ok=True)
    state=LINK/"observations.json"
    data=load(state) if state.exists() else {"baseline":BASE,"clients":{}}
    if args.step=="baseline":
        for client in CLIENTS:
            data["clients"][client]={"base":materialize(client,"base")}
            print("Reproduced",client,data["clients"][client]["base"]["elf"],flush=True)
        save(state,data)
        return
    for client in CLIENTS:
        row=data["clients"][client]
        if sha(LINK/client/"base/program")!=row["base"]["elf"]:
            raise ValueError("baseline changed "+client)
        if args.step=="variants":
            for mode in MODES[1:]:
                row[mode]=materialize(client,mode)
                print(client,mode,row[mode]["elfBytes"],"removed",row[mode]["removed"],flush=True)
            if client in ("q4","q5"):
                control=materialize(client,"gc-retain-unknown")
                data.setdefault("conservative",{})[client]=control
                print(client,"gc-retain-unknown",control["elfBytes"],flush=True)
        else:
            data.setdefault("timing",{})[client]=measure(client,row)
        save(state,data)
    if args.step=="measure":
        members={}
        for client in CLIENTS:
            for mode in (*MODES,* (["gc-retain-unknown"] if client in data["conservative"] else [])):
                for name in ("link.map","map-inputs.json","removed.log","link.stderr"):
                    path=LINK/client/mode/name
                    members[f"{client}/{mode}/{name}"]=path.read_bytes()
        archive=DEST/"o7-link-maps.zip"
        write_archive(archive,members)
        data["maps"]={"archive":archive.name,"sha256":sha(archive),"fileBytes":archive.stat().st_size}
        save(DEST/"o7-link.json",data)
        print("Recorded linker maps and paired physical links",flush=True)


if __name__=="__main__":
    main()
