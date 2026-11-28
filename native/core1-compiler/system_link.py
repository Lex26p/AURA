"""Link verified W5 objects with declared Linux system components and inspect the final ELF."""
from pathlib import Path
import re
import shutil
import subprocess

from allocation_link import checked, command, symbol
from publication import digest, file_hash
from system_carrier import bindings
from system_ffi import adapt_ffi, reject, trusted_provider, verify_contracts
from task_carrier import callback_ids, bridge_module
from task_link import CC_FLAGS, LINK_FLAGS, RUNTIME, glue_source as task_glue, hosted_image
from w5 import elf

MARKER=b"AURA\0Core1\0R7\0linux-sysv-amd64\0"
RELOCATIONS={"R_X86_64_PC32","R_X86_64_PLT32"}


def glue_source(model,plan):
    project=model["project"]["id"]
    system=plan["system"]
    lines=['#include <stddef.h>','#include <stdlib.h>','#include <string.h>','#include "system.h"']
    task_source=task_glue(model,plan).decode()
    cleanup="if (!aura_r7(S_SHUTDOWN,0,0,0,0,0)) return 128 + (int)aura_r7(S_STATUS,0,0,0,0,0);"
    lines.append(task_source.replace("return value;",cleanup+"\nreturn value;"))
    lines+=['uint32_t aura_r7_local(void *p,uint32_t size,uint32_t align,uint32_t space) {',
            '  return aura_r7_region(p,size,align,1,space);','}',
            'uint32_t aura_r7_fault(uint32_t status) { _Exit(128+(int)status); }']
    functions={f["id"]:f for f in plan["functions"]}
    handlers=system["handlers"]
    cases=[]
    for h in handlers:
        fn=functions[h["function"]]
        if [p["type"] for p in fn["params"]]!=["U32"] or fn["result"]!="U32":
            reject("InvalidInterruptABI",h["function"],"delivery requires U32 -> U32")
        target=symbol(project,*h["function"].split("."))
        lines.append(f"extern uint32_t {target}(uint32_t);")
        cases.append(f'case {h["id"]}: return {target}(event);')
    lines+=['uint32_t aura_r7_interrupt(uint32_t id,uint32_t event) {',
            '  (void)event; switch(id) {',*cases,'default: return 0;', '}}']
    return ("\n".join(lines+adapt_ffi(system))+"\n").encode()


def linker_layout(link,work,script_path):
    if not link:
        if script_path:
            reject("InvalidLinkerScript",str(script_path),"an application linker-layout contract is required")
        return [],{},None
    name,section,align=link["entry"],link["section"],link["alignment"]
    if (not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}",name) or name in ("main","start")
            or name.startswith(("aura_r5","aura_r6","aura_r7","aura_f_")) or
            not re.fullmatch(r"\.aura\.[A-Za-z][A-Za-z0-9_]{0,47}",section)
            or align not in (1,2,4,8,16,32,64,128,256,512,1024,2048,4096)):
        reject("InvalidLinkerLayout",name,"invalid ELF entry, section or alignment")
    if link["relocation"]!="pc-relative":
        reject("IncompatibleRelocation",link["relocation"],"expected the static PC-relative relocation profile")
    if link["script"]!="aura-layout/1":
        reject("InvalidLinkerScript",link["script"],"unknown GNU script contract")
    script=work/"system-layout.ld"
    default=f"SECTIONS {{ {section} ALIGN({align}) : {{ KEEP(*(.aura.r7.input)) }} }} INSERT AFTER .rodata;\n"
    raw=Path(script_path).read_bytes() if script_path else default.encode()
    try:
        language=re.sub(r"/\*.*?\*/"," ",raw.decode("ascii"),flags=re.S)
    except UnicodeDecodeError:
        reject("InvalidLinkerScript",name,"expected an ASCII GNU ld section fragment")
    grammar=(r"\s*SECTIONS\s*\{\s*"+re.escape(section)+rf"\s+ALIGN\s*\(\s*{align}\s*\)\s*:\s*\{{\s*"
             r"KEEP\s*\(\s*\*\s*\(\s*\.aura\.r7\.input\s*\)\s*\)\s*\}\s*\}\s*INSERT\s+"
             r"(BEFORE|AFTER)\s+(\.rodata|\.eh_frame)\s*;\s*")
    rule=re.fullmatch(grammar,language)
    if not rule:
        reject("InvalidLinkerScript",name,"script must place only the declared payload at the contracted alignment")
    script.write_bytes(raw)
    asm=work/"system-start.S"
    asm.write_text(f'.section .text.aura.entry,"ax",@progbits\n.globl {name}\n.type {name},@function\n'
                   f'{name}:\n  jmp _start\n.size {name},.-{name}\n'
                   f'.section .aura.r7.input,"a",@progbits\n.balign {align}\n'
                   '.byte '+','.join(str(b) for b in MARKER)+'\n.section .note.GNU-stack,"",@progbits\n')
    receipt={**link,"scriptHash":file_hash(script),"entrySource":file_hash(asm),"payloadHash":digest(MARKER),
             "insert":list(rule.groups()),"ownerScript":bool(script_path)}
    return ["-Wl,-e,"+name,"-Wl,-T,"+str(script)],receipt,asm


def layout_extent(raw,layout,segments):
    if not layout:
        return
    _,_,_,_,_,_,shoff,_,_,_,_,entry_size,count,names_index=elf.HEADER.unpack_from(raw)
    checked(entry_size==elf.SH.size and names_index<count and shoff+count*entry_size<=len(raw),"section table")
    headers=[elf.SH.unpack_from(raw,shoff+i*entry_size) for i in range(count)]
    nh=headers[names_index]
    names=raw[nh[4]:nh[4]+nh[5]]
    sections={}
    for s in headers:
        end=names.find(b"\0",s[0])
        checked(end>=s[0],"section name")
        sections[names[s[0]:end].decode("ascii")]=s
    name=layout["section"]
    checked(name in sections,"missing contracted section")
    s=sections[name]
    checked(s[1]==1 and s[2]==2 and s[3]%layout["alignment"]==0 and s[8]>=layout["alignment"] and
            raw[s[4]:s[4]+s[5]]==MARKER and any(seg["type"]==1 and seg["flags"]==4 and
            seg["address"]<=s[3] and s[3]+s[5]<=seg["address"]+seg["fileSize"] for seg in segments),
            "special section size, content, alignment and read-only mapping")
    direction,anchor=layout["insert"]
    other=sections[anchor]
    checked(s[3]+s[5]<=other[3] if direction=="BEFORE" else other[3]+other[5]<=s[3],"requested placement")
    layout.update(address=s[3],size=s[5],flags=s[2])


def check_foreign_object(obj,provider,nm,readelf,work):
    raw=obj.read_bytes()
    if len(raw)<elf.HEADER.size or raw[:7]!=b"\x7fELF\x02\x01\x01" or elf.HEADER.unpack_from(raw)[1:4]!=(1,62,1):
        reject("IncompatibleForeignABI",obj.name,"expected x86-64 ELF relocatable")
    decls={f["symbol"] for f in provider["functions"]}
    names=command([nm,"-g","--defined-only","--format=posix",obj],work)
    definitions=[line.split()[:2] for line in names.splitlines()]
    if {name for name,_ in definitions}!=decls or any(kind!="T" for _,kind in definitions):
        reject("IncompatibleForeignABI",obj.name,"native global definitions must be precisely the declared functions")
    text=command([readelf,"-Wr",obj],work)
    kinds=set(re.findall(r"\bR_X86_64_[A-Z0-9_]+\b",text))
    if kinds-RELOCATIONS:
        reject("IncompatibleRelocation",obj.name,", ".join(sorted(kinds-RELOCATIONS)))
    return sorted(kinds)


def check_definition_names(names,nm,objects,work):
    if not names or not objects:
        return
    lines=command([nm,"-g","--defined-only","-j",*objects],work).splitlines()
    clash=names & {line.partition("@")[0] for line in lines}
    if clash:
        reject("SystemSymbolConflict",min(clash),"symbol belongs to another linked component")


def export_source(work,exports):
    path=work/"system-exports.S"
    lines=['.section .text.aura.exports,"ax",@progbits']
    for name,target in sorted(exports.items()):
        lines.extend([f".globl {name}",f".type {name},@function",f"{name}:",f"jmp {target}",f".size {name},.-{name}"])
    path.write_text("\n".join([*lines,'.section .note.GNU-stack,"",@progbits',""]))
    return path


def verify_jumps(image,nm,targets,segments):
    if not targets:
        return {}
    symbols={}
    for line in command([nm,"-g","--defined-only","--format=posix",image],image.parent).splitlines():
        name,kind,address,*_=line.split()
        if kind=="T":
            symbols[name]=int(address,16)
    raw=image.read_bytes()
    for name,target in targets.items():
        checked(name in symbols and target in symbols,"global function entry for "+name)
        start=symbols[name]
        segs=[s for s in segments if s["type"]==1 and s["flags"]==5 and
              s["address"]<=start and start+5<=s["address"]+s["fileSize"]]
        checked(len(segs)==1,"executable trampoline "+name)
        pos=segs[0]["offset"]+start-segs[0]["address"]
        checked(raw[pos]==0xe9 and start+5+int.from_bytes(raw[pos+1:pos+5],"little",signed=True)==symbols[target],
                "direct SysV tail jump "+name)
    return targets


def link(work,ir,w5,model,plan,*,provider_path=None,script_path=None):
    work,ir=Path(work).resolve(),Path(ir).resolve()
    project=model["project"]["id"]
    system=plan["system"]
    from system_freestanding import eligible, link as link_freestanding
    if provider_path is None and eligible(model,plan):
        return link_freestanding(work,ir,w5,model,plan,script_path=script_path)
    provider,user_obj,provider_receipt=trusted_provider(provider_path,work)
    verify_contracts(system,{f["id"]:f for f in plan["functions"]},provider)
    bridge=bridge_module(model)
    stubs=[k+".o" for k,v in w5["units"].items() if v==[project,bridge]]
    checked(len(stubs)==1,"unique system ABI unit")
    stub,=stubs
    order=w5["objectOrder"]
    checked(set(order)==set(w5["objects"]) and len(order)==len(set(order)) and stub in order and "start.o" in order,
            "W5 object order")
    aliases={symbol(project,bridge,name):native for name,native in bindings(system).items()}
    units={}
    for name in order:
        path=ir/name
        checked(path.name==name and w5["objects"][name]==file_hash(path),"W5 object origin")
        obj=elf.File(path.read_bytes(),1)
        if name==stub:
            decls={s.name for s in obj.by_name.values() if s.binding==1 and s.section!="UND"}
            checked(decls==set(aliases),"system ABI declaration surface")
        elif name!="start.o":
            if any(r["kind"] not in RELOCATIONS for r in obj.relocs):
                reject("IncompatibleRelocation",name,"application relocation outside the static PC-relative profile")
            units[name]=obj
    exports={e["symbol"]:symbol(project,*e["function"].split(".")) for e in system["exports"]}
    cc,nm,ld,readelf=[Path(shutil.which(k)).resolve(strict=True) for k in ("cc","nm","ld","readelf")]
    if user_obj:
        provider_receipt["relocations"]=check_foreign_object(user_obj,provider,nm,readelf,work)
    glue=work/"system-dispatch.c"
    glue.write_bytes(glue_source(model,plan))
    layout_flags,layout,asm=linker_layout(system.get("link"),work,script_path)
    sources=[RUNTIME/"concurrency.c",RUNTIME/"system.c",glue]
    imports={d["symbol"] for d in system["imports"]}
    fixture=RUNTIME/"system_abi.c"
    if imports & {"aura_ext_mix","aura_ext_load","aura_ext_callback","aura_ext_pair","aura_ext_words"}:
        sources.append(fixture)
    if asm:
        sources.append(asm)
    if exports:
        sources.append(export_source(work,exports))
    objects={}
    source_flags={}
    for source in sources:
        obj=work/(source.stem+".o")
        flags=["-DAURA_CALLBACK=1"] if source==fixture and "aura_ext_callback" in imports else []
        if source==fixture and "aura_ext_words" in imports:
            flags.extend(["-fPIC","-DAURA_STATIC_SPAN=1"])
        command([cc,*CC_FLAGS,*flags,"-I",RUNTIME,"-c",source,"-o",obj],work)
        objects[obj]=file_hash(obj)
        source_flags[source.name]=[*CC_FLAGS,*flags]
    flags=["-Wl,--defsym="+s+"="+v for s,v in aliases.items()]
    image=work/"system-program"
    inputs=[*(ir/name for name in units),*objects]
    names=[*exports,*([layout["entry"]] if layout else []),*([f["symbol"] for f in provider["functions"]] if user_obj else [])]
    claims=set(names)
    if len(claims)!=len(names):
        reject("SystemSymbolConflict",project,"multiple components claim the same external name")
    if claims:
        if claims & aliases.keys():
            reject("SystemSymbolConflict",min(claims & aliases.keys()),"name belongs to a compiler ABI binding")
        check_definition_names(claims,nm,[p for p in inputs if p.name not in ("system-start.o","system-exports.o")],work)
        # GNU ld may provide names lazily, even when no input object defines them.
        script=command([ld,"--verbose"],work)
        script_names=set(re.findall(r"\b([A-Za-z_][A-Za-z_0-9]*)\s*=(?!=)",script))
        if claims & script_names:
            reject("SystemSymbolConflict",min(claims & script_names),"name belongs to the default linker script")
    if user_obj:
        inputs.append(user_obj)
    try:
        trace=command([cc,*LINK_FLAGS,"-Wl,-t",*flags,*layout_flags,*inputs,"-o",image],work)
    except subprocess.CalledProcessError as exc:
        details=exc.stderr.decode(errors="replace")
        for name in sorted(claims):
            if re.search(r"multiple definition of [^ \w]?"+re.escape(name)+r"\b",details):
                reject("SystemSymbolConflict",name,"multiple native definitions at final link")
        message=details[-1800:]
        if "undefined reference" in message:
            reject("UnresolvedSymbol",project,message)
        reject("SystemLinkFailure",project,message)
    host={}
    host_objects=set()
    for line in trace.splitlines():
        path=Path(line.strip())
        if path.is_absolute() and path.is_file() and not path.is_relative_to(work):
            host[path.name]=file_hash(path)
            host_objects.add(path)
    checked("libc.a" in host and "crt1.o" in host,"CRT identities")
    # Screen the complete selected archives, including weak and unused members.
    check_definition_names(claims,nm,sorted(host_objects),work)
    callbacks=[symbol(project,*fn.split(".")) for fn in callback_ids(plan)]
    callbacks += [symbol(project,*h["function"].split(".")) for h in system["handlers"]]
    verification=hosted_image(image,nm,units,aliases,w5["entrySymbol"],callbacks+sorted(imports)+sorted(exports),
                              start=layout.get("entry","_start"))
    verification["directJumps"]=verify_jumps(image,nm,{**exports,**({layout["entry"]:"_start"} if layout else {})},
                                            verification["segments"])
    layout_extent(image.read_bytes(),layout,verification["segments"])
    files=[p for p in sources if p.parent==RUNTIME]+[RUNTIME/file for file in (
            "system.h","concurrency.h","allocation.c","allocation.h")]
    receipt={"format":"AURA.Core1.SystemLink/1","profile":"hosted-linux","carrierBuildID":w5["buildID"],"carrierELF":w5["artifactHash"],
             "carrierEntry":w5["entrySymbol"],"objectHashes":w5["objects"],"applicationObjects":list(units),
             "declarationObject":{"name":stub,"hash":w5["objects"][stub]},"startupReplaced":w5["objects"]["start.o"],
             "runtimeObject":objects[work/"system.o"],"nativeObjects":{p.name:h for p,h in objects.items()},
             "dispatchSource":file_hash(glue),"sources":{p.name:file_hash(p) for p in files},"hostedInputs":host,
             "ccFlags":CC_FLAGS,"sourceFlags":source_flags,"ldFlags":LINK_FLAGS,
             "callbackIDs":callback_ids(plan),"handlers":system["handlers"],
             "imports":system["imports"],"exports":system["exports"],"layouts":system["layouts"],
             "layout":layout,"ffiProvider":provider_receipt,"validation":verification,
             "tools":{k:{"hash":file_hash(p),"version":command([p,"--version"],work).splitlines()[0]}
                      for k,p in (("cc",cc),("nm",nm),("ld",ld),("readelf",readelf))},"artifactHash":file_hash(image)}
    return image,receipt
