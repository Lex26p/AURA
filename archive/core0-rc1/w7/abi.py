"""Requalify the machine and ABI evidence on local, immutable Core0 subjects."""
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from time import perf_counter

from w4.tests.check_allocation_abi import run as historical_abi
from w6.common import ROOT, Issue, need, parse, sha
from w6.decoder import BRANCH
from w6.evidence import publish
from w6.machine import check, operands_equal
from w6.tests.machine_faults import load, qualification

OUT=ROOT/"w7/results"


def cross_decode(rows):
    llvm=shutil.which("llvm-objdump-21") or shutil.which("llvm-objdump")
    if llvm is None:
        raise Issue("HistoricalDecoderUnavailable","LLVM objdump","Unknown")
    with tempfile.TemporaryDirectory(prefix="aura-w7-isa-") as td:
        path=Path(td)
        source=path/"vectors.s";obj=path/"vectors.o"
        chunks=[]
        for i,row in enumerate(rows):
            chunks.extend([f'.section .text.v{i},"ax",@progbits',".byte "+",".join(str(b) for b in bytes.fromhex(row["bytes"]))])
        source.write_text("\n".join(chunks)+"\n")
        subprocess.run(["as","--64","-o",str(obj),str(source)],check=True,capture_output=True)
        proc=subprocess.run([llvm,"-d","-z","--no-show-raw-insn","--x86-asm-syntax=intel",str(obj)],
                            check=True,capture_output=True,text=True,timeout=20)
    observed={}
    active=None
    for line in proc.stdout.splitlines():
        header=re.match(r"Disassembly of section \.text\.v([0-9]+):",line)
        if header:
            active=int(header[1]);continue
        parsed=re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*?)\s*$",line)
        if not parsed or active is None:continue
        at,mn,tail=parsed.groups()
        need(int(at,16)==0 and active not in observed,"LLVMInstructionBoundary",line)
        raw=tail.split("#")[0].strip()
        if mn in ("rep","repz"):
            compact="".join(raw.lower().replace("es:","").replace("ds:","").split())
            need(compact in ("movsbbyteptr[rdi],byteptr[rsi]","movsbyteptr[rdi],byteptr[rsi]"),"LLVMStringOperands",raw)
            mn,ops="rep movsb",()
        else:
            mn={"movabs":"mov","sal":"shl","jz":"je","jnz":"jne"}.get(mn,mn)
            ops=tuple(x.strip() for x in raw.split(",")) if raw else ()
            # Intel shorthand SHL/S(H)R dst implies count=1 in LLVM Intel output.
            if mn in ("shl","shr") and len(ops)==1:
                ops=(*ops,"1")
            if mn in BRANCH:ops=("@"+str(int(ops[0].split()[0],16)),)
        want=rows[active]
        need((mn==want["mnemonic"] and operands_equal(mn,ops,want["operands"])),"LLVMGoldenDisagreement",
             {"index":active,"bytes":want["bytes"],"expected":[want["mnemonic"],want["operands"]],"llvm":[mn,ops]})
        observed[active]={"bytes":want["bytes"],"id":want["id"],"mnemonic":mn,"llvmOperands":ops}
    need(set(observed)==set(range(len(rows))),"LLVMGoldenCoverage",len(observed))
    return {"program":llvm,"toolHash":sha(Path(llvm).read_bytes()),"version":subprocess.check_output([llvm,"--version"],text=True).splitlines()[0],
            "vectors":[observed[i] for i in range(len(rows))]}


def qualify():
    start=perf_counter()
    out=OUT/"abi-historical"
    out.mkdir(parents=True,exist_ok=True)
    historical_abi(out)
    abi=parse((out/"abi-protocol.json").read_bytes())
    alloc=parse((out/"allocation-protocol.json").read_bytes())
    need(abi["status"]==alloc["status"]=="Accepted","SystemABIWitness",abi["status"])
    q=qualification()
    llvm=cross_decode(q["golden"])
    frozen=parse((ROOT/"w6/results/machine.json").read_bytes())["corpus"]
    corpus=[]
    paths=[(ROOT/r["manifest"],r) for r in frozen]
    paths.extend((ROOT/"w7/artifacts/numeric"/n/"program.manifest.json",None) for n in ("stress","witness"))
    seen=Counter()
    for path,fixed in paths:
        m,files,image=load(path)
        if fixed:
            need(fixed["artifactHash"]==sha(image) and fixed["buildID"]==m["buildID"],"HistoricalInput",path.name)
        stages={s:check(s,m,files,image) for s in ("assembly","object","elf")}
        mir=parse(files["module.mir"])
        forms=Counter(n["opID"] for fn in mir["functions"] for b in fn["blocks"] for n in b["instructions"])
        seen.update(forms)
        corpus.append({"manifest":path.relative_to(ROOT).as_posix(),"revision":m["revision"],"artifactHash":sha(image),
                       "buildID":m["buildID"],"machineForms":forms,"object":stages["object"]["whole"],"link":stages["elf"],
                       "assembly":stages["assembly"]})
    return {"status":"Accepted","profile":"Linux SysV x86-64 Core0 linux-x64/1; historical strict bootstrap; unchanged semantics",
            "elapsedSeconds":round(perf_counter()-start,3),"historicalW6":len(frozen),"corpus":corpus,"irOccurrences":seen,
            "goldenIDs":q["machineOpIDs"],"goldenBytes":len(q["golden"]),"GNUPlusCore0":q,"historicalLLVM":llvm,
            "decoderScope":"All frozen MachineOpID with offline W6/GNU and third LLVM on the same golden bytes. MIR corpus occurrence counts may omit nonselected forms.",
            "systemABI":abi["systemABIWitness"],"functions":abi["scope"],"allocationNegatives":alloc["negativeTests"],
            "abiNegatives":abi["negativeTests"],"pressure":alloc["pressure"],
            "decision":"retain strict W4/W5 compiler tool dependency; offline W6 paired decoder is qualified, but historical tool identities, BuildID and verifier anchor are part of compatibility",
            "filesystemIsolationReport":"w7/results/abi-no-llvm.json"}


if __name__=="__main__":
    try:
        result=qualify()
    except Issue as exc:
        publish(OUT/"abi-failure.json",{"status":exc.status,"code":exc.code,"detail":exc.detail})
        raise
    publish(OUT/"abi.json",result)
    print("Accepted",result["goldenIDs"],"MachineOpID;",len(result["corpus"]),"object/ELF packages",flush=True)
