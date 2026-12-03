"""Run the machine-interface ELF and independently examine its Linux and AMD64 contracts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import re
import resource
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha


PROJECT=ROOT/"examples/system-machine/instructions.cj1"
MODULE=PROJECT.with_name("instructions-module.cj1")
CC_REFERENCE=r"""
#include <stdio.h>
#include <stdint.h>
#include <cpuid.h>
#include <xmmintrin.h>
int main(void) {
    unsigned a,b,c,d;
    __cpuid_count(0,0,a,b,c,d);
    printf("%u %u %u %u %u\n",a,b,c,d,_mm_getcsr());
    return 0;
}
"""


def run(*command,**kwargs):
    return subprocess.run(command,capture_output=True,timeout=120,check=True,**kwargs).stdout


def words(image,mode,exitcode=0,limit=None):
    def restrict():
        resource.setrlimit(resource.RLIMIT_MEMLOCK,(limit,limit))
    got=subprocess.run([image],input=struct.pack("<Q",mode),capture_output=True,timeout=10,
                       preexec_fn=restrict if limit is not None else None)
    assert not got.stderr and got.returncode==exitcode,(mode,got.returncode,got.stderr)
    return [n for n, in struct.iter_unpack("<Q",got.stdout)]


def func_name(n):
    return "aura_place_"+n.encode().hex()


def native(image,work):
    ref=work/"cpuid.c"
    ref.write_text(CC_REFERENCE)
    run("cc","-O2",ref,"-o",work/"cpuid")
    cpu=[int(n) for n in run(work/"cpuid").split()]
    output=words(image,0)
    assert output[:4]==cpu[:4] and output[4]>0 and output[5:8]==[0x0403020100000000,55,cpu[4]],output
    expected_mmio=[n for n in (0x81,0xabcd,0x89abcdef,0xfedcba9876543210) for _ in range(2)]
    dma=[1]*13+[8198552921648689]+[1]*5
    # create/bus/write, misalignment/bounds, pin, denial, stale ack and status;
    # the original CPU word returns only after device ownership ends.
    expected=[*expected_mmio,*dma,*([1]*5),1,1,1,1,64^301,1,1]
    assert output[8:]==expected,(output[8:],expected)
    pin=words(image,1,limit=0)
    assert pin==[1]*7,pin
    orphan=words(image,2,76)
    assert orphan==[1,1],orphan
    bounds=words(image,3,70)
    assert bounds==[0x81,0x81],bounds
    return {"cpuLeafZero":cpu[:4],"tscNonzero":True,"mxcsr":cpu[4],"observations":len(output),
            "mmioReadback":expected_mmio,"dmaAndInterrupt":output[16:],"pinRefusal":pin,
            "unacknowledgedExit":76,"boundsExit":70}


def contracts(work, image):
    build=Path(str(image)+".build")
    app=build/"structured.o"
    function=func_name("exerciseMmio")
    dump=run("objdump","-d","-M","intel",f"--disassemble={function}",app).decode()
    reads={}
    for size,reg in (("BYTE","dl"),("WORD","dx"),("DWORD","edx"),("QWORD","rdx")):
        pattern=rf"\bmov\s+{reg},{size} PTR \[rax\]"
        loads=len(re.findall(pattern,dump))
        stores=len(re.findall(rf"\bmov\s+{size} PTR \[rax\],{reg}\b",dump))
        assert (loads,stores)==(3,1),(size,loads,stores,dump)
        reads[size]={"loads":loads,"stores":stores}
    fences={i:len(re.findall(r"\b"+i+r"\b",dump)) for i in ("lfence","sfence","mfence")}
    assert fences=={"lfence":1,"sfence":1,"mfence":2},fences
    instructions=run("objdump","-d",f"--disassemble={func_name('queryCpu')}",app).decode()
    for mnemonic in ("cpuid","rdtsc","stmxcsr","bswap","add"):
        assert re.search(r"\b"+mnemonic+r"\b",instructions),mnemonic

    # Call the identical accepted application object with a sentinel callee-saved register.
    # Only the process entry symbol is renamed; objcopy preserves the function's .text bytes.
    copy=work/"application.o"
    run("objcopy","--redefine-sym","_start=original_entry",app,copy)
    probe=work/"canary.s"
    probe.write_text(f""".section .text.start,"ax"
.globl _start
_start:
    andq $-16,%rsp
    subq $16,%rsp
    movq %rsp,%r12
    movabsq $0x9394575654564987,%rbx
    movq %rsp,%rdi
    xorl %esi,%esi
    call {func_name('queryCpu')}
    movl $1,%edi
    cmpq %r12,%rsp
    jne 1f
    movabsq $0x9394575654564987,%rcx
    cmpq %rcx,%rbx
    jne 1f
    xorl %edi,%edi
1:  movl $231,%eax
    syscall
.section .note.GNU-stack,"",@progbits
""")
    run("as","--64",probe,"-o",work/"canary.o")
    link=load(build/"runtime-link.json")
    objects=[build/n for n in link["objectHashes"] if n!="structured.o"]
    run("ld","-m","elf_x86_64","-static","-nostdlib","--no-undefined","-z","noexecstack",
        "-T",ROOT/"native/core1-compiler/allocation.ld",work/"canary.o",copy,*objects,"-o",work/"canary")
    assert len(run(work/"canary"))==8*8

    gate=build/"machine-irq-contract.o"
    assert link["inspectionArtifacts"][gate.name]==sha(gate) and gate.name not in link["objectHashes"]
    assert b"aura_platform_irq_ack" not in run("nm",image)
    disassembly=run("objdump","-dr",gate).decode()
    ops=[(op,arg) for op,arg in re.findall(r"\b(push|pop)\s+%(\w+)",disassembly)]
    pushed=[r for op,r in ops if op=="push"]
    popped=[r for op,r in ops if op=="pop"]
    assert len(set(pushed))==15 and list(reversed(pushed))==popped,disassembly
    assert "iretq" in disassembly and "cld" in disassembly and func_name("handleEvent") in disassembly
    assert "aura_platform_irq_ack" in disassembly
    return {"volatileTransactionsInObject":reads,"fences":fences,"stackAndRbxPreserved":True,
            "gateObject":sha(gate),"gateSavedRegisters":pushed,"gateReturn":"iretq",
            "gateExecuted":False}


def rejected(work):
    raw=load(PROJECT)
    module=load(MODULE)
    def test(case):
        label,expected=case
        model=deepcopy(raw)
        m=deepcopy(module)
        model["modules"]=[m]
        by_id={f["id"]:f for f in m["functions"]}
        wrapper=by_id["queryCpu"]["body"][0]
        cpuid=wrapper[1][0][2]
        if label=="outside":
            by_id["queryCpu"]["body"][0:1]=wrapper[1]
        elif label=="clobbers":
            cpuid[1]["clobbers"].remove("rbx")
        elif label=="register":
            cpuid[1]["inputs"][0]="rsp:U32"
        elif label=="width":
            cpuid[2][0]=["as","U8",0]
        elif label=="memory":
            wrapper[1][4][2][1]["memory"]="none"
        elif label=="flags":
            wrapper[1][3][2][1]["flags"]="preserve"
        elif label=="readonly":
            by_id["exerciseMmio"]["body"][2][2][1]="Ref<U8>"
        elif label=="irq-effects":
            by_id["handleEvent"]["body"]=[["return",["read"]]]
        elif label=="foreign-ticket":
            by_id["exerciseDma"]["locals"][1][1]="DeviceAddress"
        path=work/(label+".cj1")
        path.write_text(json.dumps(model))
        p=subprocess.run(["sh",ROOT/"aura","inspect",path],capture_output=True,timeout=120)
        assert p.returncode==1 and not p.stderr,(label,p.stderr,p.stdout)
        diagnostic=json.loads(p.stdout)["diagnostics"][0]["code"]
        assert diagnostic==expected,(label,diagnostic,expected)
        return label,diagnostic
    cases={"outside":"UnsafeMachineRequired","clobbers":"MachineAsmClobbers","register":"MachineAsmOperands",
           "width":"StructuredTypeMismatch","memory":"MachineAsmEffects","flags":"MachineAsmEffects",
           "readonly":"ReadOnlyLoan","irq-effects":"InterruptHandlerEffect","foreign-ticket":"DeviceOperands"}
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(test,cases.items()))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--elf",type=Path,default=ROOT/"build/core1/r14/machine-interface")
    image=parser.parse_args().elf.absolute()
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        manifest=load(Path(str(image)+".manifest.json"))
        assert manifest["artifactHash"]==sha(image)
        receipt={"native":native(image,work),"machine":contracts(work,image),"rejections":rejected(work),
                 "elf":manifest["artifactHash"],"buildID":manifest["buildID"],"test":sha(Path(__file__)),"status":"Accepted"}
    (ROOT/"evidence/core1/r14-machine.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print("Accepted machine instructions, all four volatile widths, DMA handoff and IRQ ABI")


if __name__=="__main__":
    main()
