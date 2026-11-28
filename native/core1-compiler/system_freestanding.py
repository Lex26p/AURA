"""Link the pure linker-layout profile directly from verified W5 objects and Linux startup."""
from pathlib import Path
import shutil
import subprocess

from allocation_link import LD_FLAGS, checked, command, inspect_image, symbol
from publication import file_hash
from system_carrier import bindings
from system_ffi import reject
from task_carrier import bridge_module
from w5 import elf

HERE=Path(__file__).resolve().parent
BASE=HERE/"system_freestanding.ld"


def eligible(model,plan):
    caps={c["id"] for c in model["project"]["requires"]}
    system=plan["system"]
    return (caps=={"unsafe","closed-sums","linker-layout"} and bool(system.get("link"))
            and not (system["imports"] or system["exports"] or system["handlers"]))


def inputs(ir,w5,model,plan):
    project=model["project"]["id"]
    bridge=bridge_module(model)
    stub,=(k+".o" for k,v in w5["units"].items() if v==[project,bridge])
    order=w5["objectOrder"]
    checked(set(order)==w5["objects"].keys() and len(set(order))==len(order) and
            {stub,"start.o"}<=set(order),"freestanding W5 units")
    surface={symbol(project,bridge,k) for k in bindings(plan["system"])}
    units={}
    for name in order:
        obj=ir/name
        checked(name==obj.name and file_hash(obj)==w5["objects"][name],"W5 object "+name)
        unit=elf.File(obj.read_bytes(),1)
        if name==stub:
            checked({s.name for s in unit.by_name.values() if s.binding==1 and s.section!="UND"}==surface,
                    "declaration ABI")
        elif name!="start.o":
            units[name]=unit
    defined={s.name for u in units.values() for s in u.by_name.values() if s.binding==1 and s.section!="UND"}
    undefined={s.name for u in units.values() for s in u.by_name.values() if s.section=="UND"}-defined
    if undefined:
        reject("UnresolvedSymbol",",".join(sorted(undefined)),"pure layout profile has only W5 application symbols")
    checked(w5["entrySymbol"] in defined,"freestanding application entry")
    return stub,units


def startup_source(entry,target):
    # _start is an alias for the independent R5 image checker; ld -e selects entry.
    return f""".section .text.start,"ax",@progbits
.globl {entry}
.type {entry},@function
{entry}:
    xor %ebp,%ebp
    and $-16,%rsp
    cld
    call {target}
    movzbl %al,%edi
    mov $60,%eax
    syscall
.size {entry},.-{entry}
.globl _start
.set _start,{entry}
.section .note.GNU-stack,"",@progbits
"""


def link(work,ir,w5,model,plan,script_path=None):
    from system_link import MARKER, linker_layout, layout_extent
    work,ir=Path(work).resolve(),Path(ir).resolve()
    checked(eligible(model,plan),"freestanding profile")
    tools={k:Path(shutil.which(k)).resolve(strict=True) for k in ("as","ld","nm")}
    stub,units=inputs(ir,w5,model,plan)
    # Hosted and freestanding routes admit exactly the same owner-script subset.
    _,layout,_=linker_layout(plan["system"]["link"],work,script_path)
    fragment=work/"system-layout.ld"
    entry=layout["entry"]
    start=work/"freestanding-start.s"
    start.write_text(startup_source(entry,w5["entrySymbol"]),encoding="ascii")
    payload=work/"freestanding-marker.s"
    payload.write_text(f'.section .aura.r7.input,"a",@progbits\n.balign {layout["alignment"]}\n.byte '+
                       ",".join(str(v) for v in MARKER)+'\n.section .note.GNU-stack,"",@progbits\n',encoding="ascii")
    start_obj,marker_obj=work/"freestanding-start.o",work/"freestanding-marker.o"
    for src,obj in ((start,start_obj),(payload,marker_obj)):
        command([tools["as"],"--64",src,"-o",obj],work)
    boot=elf.File(start_obj.read_bytes(),1)
    checked(boot.data(".text.start")==elf.BOOT and len(boot.relocs)==1 and
            boot.relocs[0]["symbol"]==w5["entrySymbol"] and boot.by_name[entry].address==0 and
            boot.by_name[entry].size==len(elf.BOOT),"checked Linux entry calls the selected W5 function")
    image=work/"system-program"
    args=[*LD_FLAGS,"-e",entry,"-T",fragment,"-T",BASE,start_obj,*(ir/n for n in units),marker_obj,"-o",image]
    try:
        command([tools["ld"],*args],work)
    except subprocess.CalledProcessError as error:
        reject("SystemLinkFailure",entry,error.stderr.decode(errors="replace")[-1200:])
    verification=inspect_image(image,tools["nm"],{**units,start_obj.name:boot},{entry:"_start"},w5["entrySymbol"])
    layout_extent(image.read_bytes(),layout,verification["segments"])
    layout.update(entrySource=file_hash(start),entryObject=file_hash(start_obj),markerSource=file_hash(payload),
                  markerObject=file_hash(marker_obj),baseScript=file_hash(BASE),entryAddress=verification["entry"])
    return image,{"format":"AURA.Core1.SystemLink/1","profile":"freestanding-linux","carrierBuildID":w5["buildID"],
                  "carrierELF":w5["artifactHash"],"carrierEntry":w5["entrySymbol"],"objectHashes":w5["objects"],
                  "declarationObject":{"name":stub,"hash":w5["objects"][stub]},"startupReplaced":w5["objects"]["start.o"],
                  "applicationObjects":list(units),"runtimeObject":None,"hostedInputs":{},"ffiProvider":None,
                  "nativeObjects":{start_obj.name:file_hash(start_obj),marker_obj.name:file_hash(marker_obj)},
                  "sources":{BASE.name:file_hash(BASE)},"ccFlags":[],"asFlags":["--64"],
                  "ldFlags":[*LD_FLAGS,"-e",entry,"-T",fragment.name,"-T",BASE.name],
                  "callbackIDs":{},"handlers":[],"imports":[],"exports":[],"layouts":plan["system"]["layouts"],
                  "layout":layout,"validation":verification,"tools":{k:{"hash":file_hash(p),
                  "version":command([p,"--version"],work).splitlines()[0]} for k,p in tools.items()},
                  "artifactHash":file_hash(image)}
