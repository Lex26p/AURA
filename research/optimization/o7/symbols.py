"""OBS-06: measure a separate symbol-free Q4 copy and its diagnostic properties."""
from pathlib import Path
import os
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from inputs import BASE, DEST, OUT, check, digest, load, save, sha
from inventory import extent, image, measure
from o5_q4_cost import EXPECTED, VALUES


def frames(path):
    result=subprocess.check_output(["readelf","--debug-dump=frames-interp",path],text=True)
    return re.findall(r"\bFDE\b.*?\bpc=([0-9a-f]+\.\.[0-9a-f]+)",result)


def stack(executable,full,at,work):
    commands=["set debuginfod enabled off","set auto-load off","set pagination off","set confirm off",
              "set disable-randomization off","file "+str(executable)]
    if full:
        commands.append("symbol-file "+str(full))
    commands.extend([f"break *{at}","run < input > output","python",
                     "f=gdb.newest_frame()","while f is not None:",
                     "    print('O7FRAME',hex(f.pc()),f.name() or '?')","    f=f.older()","end"])
    script=work/"observe.gdb"
    script.write_text("\n".join(commands)+"\n")
    run=subprocess.run(["gdb","-nx","-nh","-q","-batch","-x",script],cwd=work,
                       capture_output=True,timeout=60,env={**os.environ,"DEBUGINFOD_URLS":"","LC_ALL":"C"})
    result=re.findall(rb"^O7FRAME (0x[0-9a-f]+) (.+)$",run.stdout,re.M)
    check(run.returncode==0 and result and int(result[0][0],16)==at,run.stderr[-700:])
    return [[int(pc,16),name.decode("ascii")] for pc,name in result]


def allocated_equal(original,copy):
    old,new=image(original),image(copy)
    check(old["header"]["entry"]==new["header"]["entry"],"entry")
    allocated=lambda x:{n:(s["type"],s["flags"],s["address"],s["size"],s["sha256"])
                        for n,s in x["sections"].items() if s["alloc"]}
    check(allocated(old)==allocated(new),"allocated section contents")
    tables={".symtab",".strtab",".shstrtab"}
    before=old["sections"]
    after=new["sections"]
    check(set(before)-set(after)=={".symtab",".strtab"} and not set(after)-set(before),"removed sections")
    for name in set(before)-tables:
        check(before[name]["sha256"]==after[name]["sha256"],"retained section "+name)
    # The first Q4 LOAD contains its ELF header. A new section directory
    # changes the header fields e_shoff, e_shnum and e_shstrndx.
    masks=set(range(40,48))|set(range(60,64))
    check(len(old["segments"])==len(new["segments"]),"header count")
    differences=set()
    for p,q in zip(old["segments"],new["segments"],strict=True):
        check({k:v for k,v in p.items() if k!="sha256"}=={k:v for k,v in q.items() if k!="sha256"},"segments")
        if p["type"]=="LOAD":
            pos,size=p["offset"],p["filesz"]
            before,after=(extent(x,pos,size) for x in (original,copy))
            differences.update(pos+i for i,(a,b) in enumerate(zip(before,after,strict=True)) if a!=b)
    check(differences<=masks,"modified loaded bytes outside ELF section-directory fields")
    return sorted(differences)


def main():
    src=OUT/"inputs/q4"
    original=src/"program"
    raw=original.read_bytes()
    manifest=load(src/"program.manifest.json")
    check(digest(raw)==manifest["artifactHash"],"parent identity")
    folder=OUT/"symbols"
    folder.mkdir(exist_ok=True,parents=True)
    derived=folder/"q4-stripped"
    subprocess.run(["strip","--strip-all","-o",derived,original],check=True)
    check(sha(original)==manifest["artifactHash"],"unaltered parent")
    copy=derived.read_bytes()
    changed=allocated_equal(raw,copy)
    machine=load(src/"program.build/native-machine.json")["functions"]
    data=measure(derived,machine)
    check(".symtab" not in data["sections"] and ".strtab" not in data["sections"],"strip result")
    broken=bytearray(copy)
    broken[data["sections"][".rodata"]["offset"]]^=1
    try:
        allocated_equal(raw,bytes(broken))
    except ValueError as error:
        check("allocated section contents" in str(error),"corruption detection")
    else:
        raise AssertionError("changed constant accepted")
    fdes=frames(original)
    check(fdes and frames(derived)==fdes,"independent FDE interpretation")
    worker=machine["squareWorker"]["address"]
    replies={}
    with TemporaryDirectory(prefix="aura-o7-symbols-") as temp:
        work=Path(temp)
        for n in (1,4):
            inputs=struct.pack("<9Q",n,*VALUES)
            replies[n]=[]
            for program in (original,derived):
                result=subprocess.run([program],input=inputs,capture_output=True,timeout=25,check=True)
                check(result.stdout==struct.pack("<"+"Q"*len(EXPECTED),*EXPECTED) and not result.stderr,n)
                replies[n].append(digest(result.stdout))
        (work/"input").write_bytes(struct.pack("<9Q",1,*VALUES))
        traces={k:stack(p,s,worker,work) for k,p,s in (
            ("parent",original,None),("stripped",derived,None),("withParentSymbols",derived,original))}
    check(traces["parent"]==traces["withParentSymbols"] and len(traces["parent"])>=2,"paired symbolization")
    receipt={"format":"AURA.O7.SymbolStudy/1","base":BASE,"parentBuildID":manifest["buildID"],
             "parentELF":digest(raw),"derivedELF":digest(copy),"command":["strip","--strip-all","-o","DERIVED","PARENT"],
             "changedLoadedFileOffsets":changed,"fdeCount":len(fdes),"fdeRangesHash":digest("\n".join(fdes).encode()),
             "gdb":subprocess.check_output(["gdb","--version"],text=True).splitlines()[0],
             "squareWorker":worker,"backtraces":traces,"oneAndFourWorkerOutputs":replies,"elf":data,
             "negative":{"mutation":"one byte .rodata","rejected":"allocated section contents"}}
    save(DEST/"o7-symbols.json",receipt)
    print("Compared Q4 distribution copy, CFI ranges, three worker backtraces and execution.",flush=True)


if __name__=="__main__":
    main()
