"""Bind W5 application objects to named task callbacks and the pthread Runtime."""
from pathlib import Path
import shutil
import struct

from allocation_link import checked, command, symbol
from publication import file_hash
from task_carrier import BINDINGS, callback_ids, bridge_module
from w5 import elf


HERE = Path(__file__).resolve().parent
RUNTIME = HERE.parents[1]/"runtime"
CC_FLAGS = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-pie","-fno-ident","-pthread"]
LINK_FLAGS = ["-static","-no-pie","-pthread","-Wl,--build-id=none,--discard-none,-z,noexecstack,--no-undefined"]


def glue_source(model,plan):
    project=model["project"]["id"]
    entry=symbol(project,*plan["entry"].split("."))
    lines=['#include <stdint.h>', '#include "concurrency.h"',
           f'extern uint8_t {entry}(void);']
    cases=[]
    for name,index in callback_ids(plan).items():
        target=symbol(project,*name.split("."))
        lines.append(f'extern uint32_t {target}(uint32_t);')
        cases.append(f'case {index}: return {target}(frame);')
    lines+=['uint32_t aura_r6_step(uint32_t code,uint32_t frame) {', '(void)frame;', 'switch(code) {',
            *cases, 'default: return 0;', '}}',
            'int main(void) {',f'int value={entry}();',
            'if (!aura_r6(C_SHUTDOWN,0,0,0,0,0)) return 128 + (int)aura_r6(C_STATUS,0,0,0,0,0);',
            'return value;', '}']
    return ("\n".join(lines)+"\n").encode()


def hosted_image(image,nm,units,bindings,entry,callbacks,*,start="_start",platform=("aura_r6_step","pthread_create")):
    raw=image.read_bytes()
    ident,kind,machine,version,pc,phoff,_,_,ehsize,phsize,nseg,*_=elf.HEADER.unpack_from(raw)
    checked(ident[:7]==b"\x7fELF\x02\x01\x01" and (kind,machine,version)==(2,62,1),"hosted ELF identity")
    checked(ehsize==elf.HEADER.size and phsize==elf.PH.size and phoff+nseg*phsize<=len(raw),"hosted program headers")
    segments=[]
    for i in range(nseg):
        typ,flags,pos,va,pa,fs,ms,align=elf.PH.unpack_from(raw,phoff+i*phsize)
        checked(typ not in (2,3) and fs<=ms and pos+fs<=len(raw),"unexpected dynamic loader or invalid segment")
        if typ==1:
            checked(align>=4096 and va==pa and va%align==pos%align and (flags&3)!=3,"load permissions/alignment")
        segments.append(dict(type=typ,flags=flags,offset=pos,address=va,fileSize=fs,memorySize=ms))
    loads=[s for s in segments if s["type"]==1]
    checked(any(s["flags"]&1 and s["address"]<=pc<s["address"]+s["fileSize"] for s in loads),"process entry")
    checked([s["flags"] for s in segments if s["type"]==elf.GNU_STACK]==[6],"non-executable stack")
    checked(not command([nm,"-u",image],image.parent).strip(),"unresolved hosted symbol")
    symbols={}
    for line in command([nm,"-n","--defined-only",image],image.parent).splitlines():
        address,_,name=line.split(None,2)
        symbols[name]=int(address,16)
    checked(symbols.get(start)==pc and all(s in symbols for s in
            [entry,"main",*platform,*callbacks]),"native task/caller entry")
    checked(all(actual in symbols and symbols.get(alias)==symbols[actual] for alias,actual in bindings.items()),
            "runtime ABI bindings")
    byte_count=relocations=0
    for name,unit in units.items():
        for section in (".text",".rodata"):
            if section not in unit.sections or not unit.sections[section].size:
                continue
            block=bytearray(unit.data(section))
            labels=[s for s in unit.by_name.values() if s.section==section]
            checked(labels and all(s.name in symbols for s in labels),"omitted application symbol "+name)
            origins={symbols[s.name]-s.address for s in labels}
            checked(len(origins)==1,"rebased module symbols "+name)
            address,=origins
            for site in (r for r in unit.relocs if r["section"]==section):
                off=site["offset"]
                checked(site["kind"] in ("R_X86_64_PC32","R_X86_64_PLT32") and
                        block[off:off+4]==bytes(4) and site["symbol"] in symbols,"application relocation")
                value=symbols[site["symbol"]]+site["addend"]-(address+off)
                block[off:off+4]=struct.pack("<i",value)
                relocations+=1
            hits=[s for s in loads if s["address"]<=address and address+len(block)<=s["address"]+s["fileSize"]]
            checked(len(hits)==1 and (section!=".text" or hits[0]["flags"]==5),"application extent")
            start=hits[0]["offset"]+address-hits[0]["address"]
            checked(raw[start:start+len(block)]==block,"linked W5 bytes "+name)
            byte_count+=len(block)
    return {"entry":pc,"segments":segments,"applicationBytes":byte_count,"relocations":relocations,
            "runtimeBindings":bindings,"callbackSymbols":callbacks,"undefinedSymbols":[]}


def link(work,ir,w5,model,plan):
    work,ir=Path(work).resolve(),Path(ir).resolve()
    project=model["project"]["id"]
    bridge=bridge_module(model)
    stubs=[k+".o" for k,v in w5["units"].items() if v==[project,bridge]]
    checked(len(stubs)==1,"unique task ABI unit")
    stub,=stubs
    order=w5["objectOrder"]
    checked(set(order)==set(w5["objects"]) and len(set(order))==len(order)
            and stub in order and "start.o" in order,"W5 object order")
    bindings={symbol(project,bridge,k):v for k,v in BINDINGS.items()}
    units={}
    for name in order:
        obj=ir/name
        checked(name==obj.name and file_hash(obj)==w5["objects"][name],"W5 object origin")
        module=elf.File(obj.read_bytes(),1)
        if name==stub:
            exports={s.name for s in module.by_name.values() if s.binding==1 and s.section!="UND"}
            checked(exports==set(bindings),"task ABI declaration exports")
        elif name!="start.o":
            units[name]=module
    cc=Path(shutil.which("cc")).resolve(strict=True)
    nm=Path(shutil.which("nm")).resolve(strict=True)
    files=[RUNTIME/x for x in ("concurrency.c","concurrency.h","allocation.c","allocation.h")]
    glue=work/"task-dispatch.c"
    glue.write_bytes(glue_source(model,plan))
    objects=[work/"runtime.o",work/"dispatch.o"]
    for source,obj in zip((files[0],glue),objects,strict=True):
        command([cc,*CC_FLAGS,"-I",RUNTIME,"-c",source,"-o",obj],work)
    aliases=["-Wl,--defsym="+s+"="+v for s,v in bindings.items()]
    image=work/"task-program"
    trace=command([cc,*LINK_FLAGS,"-Wl,-t",*aliases,*(ir/n for n in units),*objects,"-o",image],work)
    host={}
    for line in trace.splitlines():
        path=Path(line.strip())
        if path.is_absolute() and path.is_file() and not path.is_relative_to(work):
            host[path.name]=file_hash(path)
    checked("libc.a" in host and "crt1.o" in host,"hosted libc/CRT receipts")
    callbacks=[symbol(project,*f.split(".")) for f in callback_ids(plan)]
    verification=hosted_image(image,nm,units,bindings,w5["entrySymbol"],callbacks)
    ld=Path(shutil.which("ld")).resolve(strict=True)
    receipt={"format":"AURA.Core1.TaskLink/1","carrierBuildID":w5["buildID"],"carrierELF":w5["artifactHash"],
             "carrierEntry":w5["entrySymbol"],"declarationObject":{"name":stub,"hash":w5["objects"][stub]},
             "startupReplaced":w5["objects"]["start.o"],"applicationObjects":list(units),"objectHashes":w5["objects"],
             "runtimeObject":file_hash(objects[0]),"dispatchObject":file_hash(objects[1]),
             "dispatchSource":file_hash(glue),"callbackIDs":callback_ids(plan),"hostedInputs":host,
             "sources":{p.name:file_hash(p) for p in files},"ccFlags":CC_FLAGS,"ldFlags":LINK_FLAGS,
             "tools":{k:{"hash":file_hash(p),"version":command([p,"--version"],work).splitlines()[0]}
                      for k,p in (("cc",cc),("nm",nm),("ld",ld))},
             "validation":verification,"artifactHash":file_hash(image)}
    return image,receipt
