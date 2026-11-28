"""Link verified W5 application objects to the single freestanding R5 platform adapter."""
from pathlib import Path
import os
import shutil
import struct
import subprocess

from allocation_carrier import BRIDGE_FUNCTIONS, bridge_module
from publication import file_hash
from w5 import elf


HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parents[1] / "runtime"
CC_FLAGS = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
            "-fno-stack-protector", "-fno-pie", "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables", "-fno-ident", "-c"]
LD_FLAGS = ["-m", "elf_x86_64", "-static", "-nostdlib", "--no-undefined", "--fatal-warnings",
            "--build-id=none", "--discard-none", "-z", "noexecstack", "-z", "max-page-size=4096"]


def checked(condition, explanation):
    if not condition:
        raise ValueError("AllocationLink: "+explanation)


def command(args, cwd):
    return subprocess.run(args,cwd=cwd,env={**os.environ,"LC_ALL":"C"},capture_output=True,
                          check=True,timeout=60).stdout.decode("utf8")


def symbol(project, module, name):
    return "aura_f_"+"_".join(x.encode("utf8").hex() for x in (project,module,name))


def inspect_image(image, nm, units, aliases, entry):
    """Check the final ELF loader view and every linked application instruction/relocation."""
    data=image.read_bytes()
    ident,kind,machine,version,pc,phoff,_,_,ehsize,phsize,nseg,*_ = elf.HEADER.unpack_from(data)
    checked(ident[:7]==b"\x7fELF\x02\x01\x01" and (kind,machine,version)==(2,62,1),
            "expected little-endian x86-64 ET_EXEC")
    checked(ehsize==elf.HEADER.size and phsize==elf.PH.size and nseg==4 and
            phoff+nseg*phsize<=len(data),"unexpected program header table")
    segments=[]
    for i,(kind,flags) in enumerate(((1,5),(1,4),(1,6),(elf.GNU_STACK,6))):
        typ,rights,pos,va,pa,fs,ms,align=elf.PH.unpack_from(data,phoff+i*phsize)
        checked((typ,rights)==(kind,flags) and fs<=ms and pos+fs<=len(data),"invalid segment bounds or permissions")
        if ms and typ==1:
            checked(align==4096 and va==pa and va%align==pos%align,"invalid load address")
        segments.append({"type":typ,"flags":rights,"offset":pos,"address":va,"fileSize":fs,"memorySize":ms})
    loads=[s for s in segments if s["type"]==1 and s["memorySize"]]
    for a,b in zip(loads,loads[1:]):
        checked(a["address"]+a["memorySize"]<=b["address"],"overlapping load segments")
    checked(pc==loads[0]["address"] and segments[3]["memorySize"]==0,"invalid entry or stack")
    checked(not command([nm,"-u",image],image.parent).strip(),"undefined final symbols")
    symbols={}
    for line in command([nm,"-n","--defined-only",image],image.parent).splitlines():
        addr,_,name=line.split(None,2)
        symbols[name]=int(addr,16)
    checked(symbols.get("_start")==pc and entry in symbols,"startup and source entry")
    for alias,actual in aliases.items():
        checked(actual in symbols and symbols.get(alias)==symbols[actual],"incorrect runtime binding "+alias)
    total=relocations=0
    for name,unit in units.items():
        for section in (".text.start",".text",".rodata"):
            if section not in unit.sections or not unit.sections[section].size:
                continue
            block=bytearray(unit.data(section))
            local=[s for s in unit.by_name.values() if s.section==section]
            checked(bool(local),"missing origins in "+name+":"+section)
            origins={symbols[s.name]-s.address for s in local if s.name in symbols}
            checked(len(origins)==1 and all(s.name in symbols for s in local),"linked application symbol extent")
            address,=origins
            for site in (r for r in unit.relocs if r["section"]==section):
                off=site["offset"]
                target=symbols[site["symbol"]]
                delta=target+site["addend"]-(address+off)
                checked(site["kind"] in ("R_X86_64_PC32","R_X86_64_PLT32") and block[off:off+4]==bytes(4),
                        "unexpected relocation in "+name)
                block[off:off+4]=struct.pack("<i",delta)
                relocations+=1
            seg,=[s for s in loads if s["address"]<=address and address+len(block)<=s["address"]+s["fileSize"]]
            start=seg["offset"]+address-seg["address"]
            checked(data[start:start+len(block)]==block,"linked instruction or constant mismatch in "+name)
            total+=len(block)
    return {"entry":pc,"segments":segments,"applicationBytes":total,"relocations":relocations,
            "runtimeBindings":aliases,"undefinedSymbols":[]}


def link(work, ir, w5, model):
    work,ir=Path(work).resolve(),Path(ir).resolve()
    project=model["project"]["id"]
    bridge=bridge_module(model)
    expected=[key+".o" for key,owner in w5["units"].items() if owner==[project,bridge]]
    checked(len(expected)==1,"exactly one trusted declaration object required")
    stub,=expected
    aliases={symbol(project,bridge,k):v for k,v in BRIDGE_FUNCTIONS.items()}
    order=w5["objectOrder"]
    checked(set(order)==set(w5["objects"]) and stub in order and len(set(order))==len(order),"object order")
    units={}
    for name in order:
        path=ir/name
        checked(name==path.name and file_hash(path)==w5["objects"][name],"unverified backend object "+name)
        obj=elf.File(path.read_bytes(),1)
        if name==stub:
            exports={s.name for s in obj.by_name.values() if s.binding==1 and s.section!="UND"}
            checked(exports==set(aliases),"unexpected declaration symbols")
        else:
            units[name]=obj
    tools={tool:Path(shutil.which(tool)).resolve(strict=True) for tool in ("cc","ld","nm")}
    runtime=work/"runtime.o"
    image=work/"allocation-program"
    sources=[RUNTIME/"allocation.c",RUNTIME/"allocation.h",HERE/"allocation.ld"]
    command([tools["cc"],*CC_FLAGS,sources[0],"-o",runtime],work)
    checked(not command([tools["nm"],"-u",runtime],work).strip(),"runtime must be freestanding")
    bindings=["--defsym="+alias+"="+impl for alias,impl in aliases.items()]
    command([tools["ld"],*LD_FLAGS,"-T",sources[2],*bindings,*(ir/n for n in units),runtime,"-o",image],work)
    verification=inspect_image(image,tools["nm"],units,aliases,w5["entrySymbol"])
    receipt={"format":"AURA.Core1.AllocationLink/1","carrierBuildID":w5["buildID"],
             "carrierELF":w5["artifactHash"],"carrierEntry":w5["entrySymbol"],
             "declarationObject":{"name":stub,"hash":w5["objects"][stub]},"applicationObjects":list(units),
             "objectHashes":w5["objects"],"runtimeObject":file_hash(runtime),"artifactHash":file_hash(image),
             "sources":{p.name:file_hash(p) for p in sources},"ccFlags":CC_FLAGS,"ldFlags":LD_FLAGS,
             "tools":{k:{"hash":file_hash(p),"version":command([p,"--version"],work).splitlines()[0]}
                      for k,p in tools.items()},"validation":verification}
    return image,receipt
