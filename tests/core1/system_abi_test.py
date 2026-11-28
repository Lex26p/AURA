"""Exercise an owner-supplied ET_REL provider, independent SysV caller, and GNU ld fragment."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/"build/core1/r7"


def digest(path):
    return "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()


C_PROVIDER="""
#include <stdint.h>
#include <stddef.h>
struct foreign_pair { uint32_t left, right; };
_Static_assert(sizeof(struct foreign_pair)==8 && offsetof(struct foreign_pair,right)==4,"ABI");
uint32_t owner_pair(struct foreign_pair value) { return 3u*value.left+value.right; }
"""

# Independent entry-side ABI observation; compiler-generated code cannot
# change the expected register, stack alignment, or argument representation.
ASM_PROVIDER="""
.text
.globl owner_mix
.type owner_mix,@function
owner_mix:
    mov %rsp,%rax
    and $15,%eax
    cmp $8,%eax
    jne .Lbad_mix
    lea (%rdi,%rdi,2),%eax
    add %esi,%eax
    ret
.Lbad_mix:
    mov $255,%eax
    ret
.size owner_mix,.-owner_mix
.globl owner_callback
.type owner_callback,@function
owner_callback:
    push %rbp
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
    sub $8,%rsp
    mov $11,%ebp
    mov $22,%ebx
    mov $33,%r12d
    mov $44,%r13d
    mov $55,%r14d
    mov $66,%r15d
    call aura_exported_step
    cmp $11,%rbp
    jne .Lbad_callback
    cmp $22,%rbx
    jne .Lbad_callback
    cmp $33,%r12
    jne .Lbad_callback
    cmp $44,%r13
    jne .Lbad_callback
    cmp $55,%r14
    jne .Lbad_callback
    cmp $66,%r15
    jne .Lbad_callback
    add $1,%eax
    jmp .Ldone
.Lbad_callback:
    mov $255,%eax
.Ldone:
    add $8,%rsp
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    pop %rbp
    ret
.size owner_callback,.-owner_callback
.section .note.GNU-stack,"",@progbits
"""
SCRIPT="SECTIONS { .aura.owner ALIGN(32) : { KEEP(*(.aura.r7.input)) } } INSERT BEFORE .eh_frame;\n"


def execute(work):
    model=json.loads((ROOT/"examples/system/foreignABI.cj1").read_bytes())
    model["project"]["id"]="ownerABI"
    project=model["project"]
    project["requires"].append({"id":"linker-layout","version":1})
    project["catalogs"]["linker-layout"]=1
    contract=project["system"]
    contract["link"]={"entry":"aura_owner_entry","section":".aura.owner","alignment":32,
                      "relocation":"pc-relative","script":"aura-layout/1"}
    contract["exports"].append({**contract["exports"][0],"symbol":"inventoryStep"})
    renames={k:"owner_"+k.split("_")[-1] for k in ("aura_ext_mix","aura_ext_pair","aura_ext_callback")}
    for f in contract["imports"]:
        f["symbol"]=renames[f["symbol"]]
    for op in model["modules"][0]["functions"][0]["ops"][0]["ops"]:
        if op["op"]=="ffi.call":
            op["symbol"]=renames[op["symbol"]]
    source=work/"owner.cj1"
    source.write_text(json.dumps(model))
    (work/"provider.c").write_text(C_PROVIDER)
    (work/"probe.S").write_text(ASM_PROVIDER)
    script=work/"owner.ld"
    script.write_text(SCRIPT)
    for name,target in (("provider.c","ffi.o"),("probe.S","probe.o")):
        subprocess.run(["cc","-std=c11","-O2","-fno-pie","-fno-ident","-c",name,"-o",target],cwd=work,check=True)
    subprocess.run(["ld","-r","ffi.o","probe.o","-o","provider.o"],cwd=work,check=True)
    decl=work/"provider.json"
    manifest={"format":"AURA.Core1.FFIProvider/1","object":"provider.o","objectHash":digest(work/"provider.o"),
              "functions":contract["imports"],"layouts":contract["layouts"]}
    decl.write_text(json.dumps(manifest))
    image=work/"program"
    def build():
        result=subprocess.run(["sh",ROOT/"aura","build",source,"--output",image,"--ffi-provider",decl,
                               "--linker-script",script],capture_output=True,timeout=420)
        return result.returncode,json.loads(result.stdout)
    exitcode,receipt=build()
    assert exitcode==0 and receipt["published"],receipt
    published=json.loads(Path(str(image)+".manifest.json").read_bytes())
    link=json.loads((Path(str(image)+".build")/"runtime-link.json").read_bytes())
    native=subprocess.run([image],capture_output=True,timeout=10)
    assert (native.returncode,native.stdout,native.stderr)==(3,b"",b"")
    assert link["ffiProvider"]["objectHash"]==manifest["objectHash"] and link["layout"]["ownerScript"]
    assert (link["layout"]["insert"],link["layout"]["scriptHash"])==(["BEFORE",".eh_frame"],digest(script))
    assert link["validation"]["undefinedSymbols"]==[] and (link["layout"]["address"]%32)==0
    exe_hash=digest(image)
    sidecar=Path(str(image)+".manifest.json")
    manifest_hash=digest(sidecar)
    jumps=link["validation"]["directJumps"]
    assert jumps["aura_owner_entry"]=="_start" and jumps["inventoryStep"]==jumps["aura_exported_step"]
    collisions={}
    for case,name in (("export","main"),("entry","strcoll")):
        other=deepcopy(model)
        other_system=other["project"]["system"]
        if case=="export":
            other_system["exports"].append({**contract["exports"][0],"symbol":name})
        else:
            other_system["link"]["entry"]=name
        source.write_text(json.dumps(other))
        rc,failure=build()
        assert rc==1 and failure["published"] is False and failure["stage"]=="link",failure
        diag=failure["diagnostics"][0]
        assert diag["code"]=="SystemSymbolConflict" and diag["detail"]["resource"]==name,failure
        assert digest(image)==exe_hash and digest(sidecar)==manifest_hash
        collisions[case]=failure
    source.write_text(json.dumps(model))
    # Check denied publication also preserves a previously accepted artifact.
    wrong=deepcopy(manifest)
    wrong["functions"][0]["params"]=["U8","U8"]
    decl.write_text(json.dumps(wrong))
    bad,rejected=build()
    assert bad==1 and rejected["status"]=="Rejected" and rejected["published"] is False and digest(image)==exe_hash,rejected
    assert rejected["diagnostics"][0]["code"]=="IncompatibleForeignABI" and rejected["stage"]=="link",rejected
    # A genuine absolute relocation in an otherwise well formed ET_REL. This
    # is an inert data reference, independent of the CJ1 relocation declaration.
    (work/"absolute.S").write_text('.section .rodata,"a",@progbits\n.long aura_exported_step\n'
                                   '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(["cc","-c","absolute.S","-o","absolute.o"],cwd=work,check=True)
    subprocess.run(["ld","-r","ffi.o","probe.o","absolute.o","-o","absolute-provider.o"],cwd=work,check=True)
    manifest.update(object="absolute-provider.o",objectHash=digest(work/"absolute-provider.o"))
    decl.write_text(json.dumps(manifest))
    bad,relocation=build()
    assert bad==1 and relocation["published"] is False and digest(image)==exe_hash,relocation
    assert relocation["diagnostics"][0]["code"]=="IncompatibleRelocation" and relocation["stage"]=="link",relocation
    return {"format":"AURA.Core1.OwnerABITest/1","status":"Accepted","exit":native.returncode,
            "stdoutHex":native.stdout.hex(),"stderrHex":native.stderr.hex(),"elf":exe_hash,
            "buildID":published["buildID"],"runtimeObject":link["runtimeObject"],"layout":link["layout"],
            "provider":link["ffiProvider"],"negative":rejected,"absoluteRelocation":relocation,
            "symbolConflicts":collisions,"directJumps":jumps,
            "observations":["SysV first two integer registers","SysV callee stack alignment",
                            "six preserved integer registers across native AURA export","C by-value pair",
                            "owner-selected linker fragment","bad provider rejected; prior ELF retained"]}


def foreign_span(work):
    original=ROOT/"fixtures/core1/r7/foreignSpan.cj1"
    source=work/"span.cj1"
    image=work/"span"
    def build():
        proc=subprocess.run(["sh",ROOT/"aura","build",source,"--output",image],capture_output=True,timeout=420)
        return proc.returncode,json.loads(proc.stdout)
    source.write_bytes(original.read_bytes())
    rc,ok=build()
    assert rc==0 and ok["published"],ok
    prog=subprocess.run([image],capture_output=True,timeout=10)
    assert (prog.returncode,prog.stdout,prog.stderr)==(1,b"",b"")
    prior=digest(image)
    failures={}
    for code in ("PointerPermission","StalePointer"):
        model=json.loads(original.read_bytes())
        ops=model["modules"][0]["functions"][0]["ops"][0]["ops"]
        if code=="PointerPermission":
            ops[1]["mode"]="mut"
        else:
            ops[6],ops[7]=ops[7],ops[6]
        source.write_text(json.dumps(model))
        rc,failed=build()
        assert (rc==1 and failed["published"] is False and failed["diagnostics"][0]["code"]==code
                and digest(image)==prior),failed
        failures[code]=failed
    return {"elf":prior,"exit":prog.returncode,"failures":failures}


if __name__=="__main__":
    BASE.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BASE) as tmp:
        report=execute(Path(tmp))
        report["foreignSpan"]=foreign_span(Path(tmp))
    (BASE/"ffi.json").write_text(json.dumps(report,indent=2)+"\n")
    print(report["status"],report["elf"],report["exit"])
