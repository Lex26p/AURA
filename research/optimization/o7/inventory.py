"""Measure file, section and loader extents of the qualified Linux ELF products."""
import argparse
from collections import Counter
import gzip
from pathlib import Path
import re
import subprocess
import sys

from inputs import BASE, DEST, OUT, ROOT, check, digest, load, save

sys.path.insert(0,str(ROOT/"archive/core0-rc1"))
from w5.elf import HEADER, PH, SH, SYM, RELA, string_at

PT={0:"NULL",1:"LOAD",2:"DYNAMIC",3:"INTERP",4:"NOTE",6:"PHDR",7:"TLS",
    0x6474e550:"GNU_EH_FRAME",0x6474e551:"GNU_STACK",0x6474e552:"GNU_RELRO",0x6474e553:"GNU_PROPERTY"}


def extent(data,offset,size):
    check(0<=offset<=len(data) and 0<=size<=len(data)-offset,"ELF file extent")
    return data[offset:offset+size]


def image(data):
    ident,kind,arch,ver,entry,po,so,flags,hs,ps,pn,ss,sn,si=HEADER.unpack_from(data)
    check(ident[:7]==b"\x7fELF\x02\x01\x01" and arch==62 and ver==1 and hs==HEADER.size,"ELF64 AMD64")
    check(kind in (1,2) and (not pn or ps==PH.size) and ss==SH.size and 0<si<sn,"table dimensions")
    rows=list(SH.iter_unpack(extent(data,so,ss*sn)))
    names=extent(data,rows[si][4],rows[si][5])
    sections={}
    for i,(n,t,f,va,pos,size,link,info,align,entsize) in enumerate(rows):
        name=string_at(names,n,"SectionName")
        check(name not in sections,"duplicate section name")
        raw=extent(data,pos,size) if t!=8 else b""
        sections[name]={"index":i,"type":t,"flags":f,"alloc":bool(f&2),"tls":bool(f&0x400),"nobits":t==8,
                        "address":va,"offset":pos,"size":size,"fileBytes":len(raw),"link":link,"info":info,
                        "alignment":align,"entrySize":entsize,"sha256":digest(raw) if t!=8 else None}
    segments=[]
    for t,f,pos,va,pa,fs,ms,align in PH.iter_unpack(extent(data,po,ps*pn)):
        congruent=align<=1 or va%align==pos%align
        if t==1:
            # GNU ld emits an empty placeholder for an absent .rodata output.
            check(fs<=ms and (not ms or congruent),"invalid non-empty PT_LOAD")
        segments.append({"type":PT.get(t,hex(t)),"typeID":t,"flags":f,"offset":pos,"address":va,"physical":pa,
                         "filesz":fs,"memsz":ms,"alignment":align,"congruent":congruent,
                         "sha256":digest(extent(data,pos,fs))})
    return {"header":{"ident":ident.hex(),"type":kind,"machine":arch,"version":ver,"entry":entry,"flags":flags,
                      "ehsize":hs,"phoff":po,"phnum":pn,"phentsize":ps,"shoff":so,"shnum":sn,"shentsize":ss,
                      "shstrndx":si},"sections":sections,"segments":segments}


def symbols(data,parts):
    by_index={row["index"]:row for row in parts.values()}
    result=[]
    for name,row in parts.items():
        if row["type"] not in (2,11):
            continue
        strings=by_index[row["link"]]
        names=extent(data,strings["offset"],strings["fileBytes"])
        check(row["entrySize"]==SYM.size,name)
        for n,info,other,sidx,va,size in SYM.iter_unpack(extent(data,row["offset"],row["fileBytes"])):
            result.append({"name":string_at(names,n,"SymbolName"),"section":sidx,"binding":info>>4,
                           "type":info&15,"visibility":other&3,"address":va,"size":size})
    return result


def segment_union(loads,offset,size):
    total=0
    stop=0
    for start,end in sorted((s[offset],s[offset]+s[size]) for s in loads if s[size]):
        total+=max(0,end-max(start,stop))
        stop=max(stop,end)
    return total


def measure(path,application):
    data=path.read_bytes()
    result=image(data)
    sections=result["sections"]
    syms=symbols(data,sections)
    defined={s["name"] for s in syms if s["section"]!=0}
    loads=[s for s in result["segments"] if s["type"]=="LOAD"]
    check(any(s["flags"]&1 and s["address"]<=result["header"]["entry"]<s["address"]+s["filesz"]
              for s in loads),"entry in file-backed executable segment")
    # Binutils supplies a second reader and its TLS-aware section-to-segment mapping.
    ph=subprocess.check_output(["readelf","-lW",path],text=True)
    sizes=[(int(m[1],16),int(m[2],16)) for m in re.finditer(
        r"^\s*LOAD\s+\S+\s+\S+\s+\S+\s+(0x[\da-f]+)\s+(0x[\da-f]+)",ph,re.M|re.I)]
    check(sizes==[(s["filesz"],s["memsz"]) for s in loads],"independent readelf LOAD extents")
    mappings=re.findall(r"^[ \t]*(\d+)[ \t]*(.*?)[ \t]*$",ph.split("Section to Segment mapping:")[-1],re.M)
    check(len(mappings)==len(result["segments"]),"readelf section-to-segment coverage")
    for i,names in mappings:
        result["segments"][int(i)]["sections"]=names.split()
    relocations={}
    for name,row in sections.items():
        if row["type"]==4:
            check(row["entrySize"]==RELA.size,name)
            entries=RELA.iter_unpack(extent(data,row["offset"],row["size"]))
            relocations[name]=dict(Counter(str(info&0xffffffff) for _,info,_ in entries))
    names={f["symbol"] for f in application.values()}
    result.update({"sha256":digest(data),"bytes":len(data),"gzipBytes":len(gzip.compress(data,compresslevel=9,mtime=0)),
                   "loadFileSum":sum(s["filesz"] for s in loads),"loadMemSum":sum(s["memsz"] for s in loads),
                   "loadFileUnion":segment_union(loads,"offset","filesz"),"loadMemUnion":segment_union(loads,"address","memsz"),
                   "applicationPresent":sorted(names&defined),"applicationAbsent":sorted(names-defined),
                   "symbols":len(syms),"definedFuncSymbols":sum(s["section"]!=0 and s["type"]==2 for s in syms),
                   "definedIFuncSymbols":sum(s["section"]!=0 and s["type"]==10 for s in syms),
                   "relocations":relocations,"debugSections":[n for n in sections if n.startswith((".debug_",".zdebug_"))]})
    return result


def collect(variants):
    products=load(DEST/"o7-inputs.json")["products"]
    results={}
    for label in products:
        src=OUT/"inputs"/label
        machine=load(src/"program.build/native-machine.json")["functions"]
        modes=("base","sections","gc") if variants else ("archive",)
        if variants and label not in ("q1","q4","q5"):
            continue
        if variants and label in ("q4","q5"):
            modes+=("gc-retain-unknown",)
        group={}
        for mode in modes:
            folder=src if mode=="archive" else OUT/"link"/label/mode
            path=folder/"program"
            obj=(src/"program.build" if mode=="archive" else folder)/"structured.o"
            result=measure(path,machine)
            if mode in ("base","archive"):
                check(result["sha256"]==products[label]["elf"] and not result["applicationAbsent"],label)
            raw=obj.read_bytes()
            result["applicationObject"]={"bytes":len(raw),"sha256":digest(raw),
                "executableSections":{n:s["size"] for n,s in image(raw)["sections"].items() if s["flags"]&4}}
            group[mode]=result
        results[label]=group
    return {"format":"AURA.O7.ELFInventory/1","base":BASE,"products":results}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--variants",action="store_true")
    args=cli.parse_args()
    report=collect(args.variants)
    save(DEST/("o7-elf-variants.json" if args.variants else "o7-elf-base.json"),report)
    print("Measured all ELF headers, sections and program headers for",", ".join(report["products"]))
