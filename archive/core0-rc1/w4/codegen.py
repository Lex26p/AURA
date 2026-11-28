"""Render closed MIR statements and check their actual ET_REL encodings with two decoders."""
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from w1.wire import HASH
from .isa import IDENT, describe
from .wire import ERRORS, MAX_BYTES, MachineResult, Problem, mir_hash, problem, same


def emit(mir):
    m=mir.model() if isinstance(mir,MachineResult) else mir
    if not all(isinstance(m.get(k),str) and HASH.fullmatch(m[k]) for k in ("mirHash","oirHash","revision")):
        raise Problem("InvalidMIR","machine generation identity")
    same(m["mirHash"],mir_hash(m),"exact machine input","/mirHash","Integrity")
    out=["# AURA MIR/1 "+m["mirHash"],"# OIR "+m["oirHash"],"# revision "+m["revision"],
         ".intel_syntax noprefix",".text"]
    for f in m["functions"]:
        sym=f["symbol"]
        if not IDENT.fullmatch(sym) or not sym.startswith("aura_f_"):
            raise Problem("InvalidSymbol","function assembly symbol")
        out.extend([".globl "+sym,".type "+sym+", @function",sym+":"])
        for b in f["blocks"]:
            label=b["label"]
            if not IDENT.fullmatch(label) or not label.startswith(".L"):
                raise Problem("InvalidSymbol","local assembly label")
            out.append(label+":")
            for n in b["instructions"]:
                describe(n["mnemonic"],n["operands"])
                out.append("    "+n["mnemonic"]+(" "+", ".join(n["operands"]) if n["operands"] else ""))
        out.append(".size "+sym+", .-"+sym)
    if m["statics"]:
        out.append(".section .rodata")
    for d in m["statics"]:
        sym=d["symbol"]; alignment=d["alignment"]; data=d["bytes"]
        if (not IDENT.fullmatch(sym) or not sym.startswith("aura_d_") or type(alignment) is not int or
                alignment not in (1,2,4,8) or not re.fullmatch(r"(?:[a-f0-9]{2})*",data) or len(data)!=2*d["size"]):
            raise Problem("InvalidStatic","closed static data definition")
        out.extend([".balign "+str(alignment),".globl "+sym,".hidden "+sym,".type "+sym+", @object",sym+":"])
        for i in range(0,len(data),64):
            out.append("    .byte "+", ".join("0x"+data[j:j+2] for j in range(i,min(len(data),i+64),2)))
        out.append(".size "+sym+", .-"+sym)
        if not data:
            out.append("    .byte 0")  # addressable backing, outside the zero-byte semantic object
    out.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(out)+"\n"


def run(args, cwd):
    try:
        result=subprocess.run(args,cwd=cwd,env={**os.environ,"LC_ALL":"C"},stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=40,check=False)
    except (FileNotFoundError,subprocess.TimeoutExpired) as exc:
        raise Problem("InvalidEvidence","independent encoding/decoding tool unavailable",actual=args[0]) from exc
    if result.returncode:
        raise Problem("MachineEncoding","external tool rejected machine artifact",actual=result.stderr.decode(errors="replace")[:400])
    return result.stdout.decode("utf8",errors="strict")


def normalized(token, size=0):
    s=token.lower().replace(" ","").replace("ds:","").replace("es:","")
    s=re.sub(r"0x[0-9a-f]+",lambda m:str(int(m[0],16)),s).replace("+-","-")
    s=re.sub(r"\+0\]","]",s)
    if re.fullmatch(r"-?\d+",s) and size:
        return str(int(s) % (1<<size))
    return s


def check_decoded(m, listing, names, rels, tool):
    if re.search(r"^\s*[0-9a-f]+:\s+(?:\(bad\)|<unknown>|\.byte)(?:\s|$)", listing, re.M):
        raise Problem("InvalidEvidence",tool+" could not identify a machine instruction","/.text")
    rows=[]
    for line in listing.splitlines():
        hit=re.match(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9.]*)\s*(.*?)\s*$",line)
        if hit:
            addr,mnemonic,tail=hit.groups()
            tail=tail.split("#")[0].strip()
            rows.append((int(addr,16),mnemonic,tail))
    submitted=[(n,b["label"],j) for f in m["functions"] for b in f["blocks"] for j,n in enumerate(b["instructions"])]
    if len(rows)!=len(submitted):
        raise Problem("DecodeMismatch",tool+" instruction boundaries","/.text",len(submitted),len(rows))
    consumed=set()
    for i,((n,label,j),(address,mn,tail)) in enumerate(zip(submitted,rows,strict=True)):
        loc="/instructions/"+n["id"]
        if j==0 and names.get(label)!=address:
            raise Problem("DecodeMismatch",tool+" label position",loc,names.get(label),address)
        name=n["mnemonic"]
        if name=="rep movsb" and mn in ("rep","repz"):
            parts=tail.split(None,1)
            if (len(parts)!=2 or parts[0] not in ("movs","movsb") or
                    normalized(parts[1])!="byteptr[rdi],byteptr[rsi]"):
                raise Problem("DecodeMismatch",tool+" repeated byte copy width and address registers",loc,actual=tail)
            continue
        aliases={"movabs":"mov","sal":"shl","jz":"je","jnz":"jne","jc":"jb","setc":"setb"}
        if aliases.get(mn,mn)!=name:
            raise Problem("DecodeMismatch",tool+" mnemonic",loc,name,mn)
        target_ops=n["operands"]; decoded_ops=[v.strip() for v in tail.split(",")] if tail else []
        if name=="imul" and len(target_ops)==2 and n["operandTypes"][-1]["kind"]=="imm" and len(decoded_ops)==3:
            if decoded_ops[0]==decoded_ops[1]: decoded_ops.pop(1)
        if len(decoded_ops)!=len(target_ops):
            raise Problem("DecodeMismatch",tool+" operand count",loc,target_ops,decoded_ops)
        for wanted,actual,op in zip(target_ops,decoded_ops,n["operandTypes"],strict=True):
            end=rows[i+1][0] if i+1<len(rows) else address+16
            if op["kind"]=="symbol" or op.get("base")=="rip":
                dest=op.get("name",op.get("symbol"))
                reloc=rels.get(end-4)
                if reloc and reloc[1]==dest and address<=end-4:
                    allowed={"R_X86_64_PLT32","R_X86_64_PC32"} if name=="call" else {"R_X86_64_PC32"}
                    if reloc[0] not in allowed or reloc[2]!=-4:
                        raise Problem("InvalidRelocation",tool+" relocation kind/addend",loc,actual=reloc)
                    consumed.add(end-4)
                    if op["kind"]=="mem" and "[rip" not in normalized(actual):
                        raise Problem("DecodeMismatch",tool+" expected RIP-relative address",loc,wanted,actual)
                    continue
                if op["kind"]=="symbol":
                    place=actual.split()[0]
                    if re.fullmatch(r"(?:0x)?[0-9a-f]+",place) and int(place,16)==names.get(dest):
                        continue
                raise Problem("InvalidRelocation",tool+" instruction target",loc,wanted,actual)
            left=normalized(wanted,n["widths"][0]); right=normalized(actual,n["widths"][0])
            if name=="lea":
                right=re.sub(r"^(?:byte|word|dword|qword)ptr","",right)
            if left!=right:
                raise Problem("DecodeMismatch",tool+" decoded register, width, address or immediate",loc,wanted,actual)
    if set(rels)!=consumed:
        raise Problem("InvalidRelocation",tool+" unexpected text relocation",actual=sorted(set(rels)-consumed))
    return rows


def validate_artifact(artifact,mir):
    try:
        m=mir.model() if isinstance(mir,MachineResult) else mir
        expected=emit(m).encode("utf8")
        supplied=artifact.encode("utf8") if isinstance(artifact,str) else bytes(artifact)
        if len(supplied)>MAX_BYTES: raise Problem("ResourceLimit","machine artifact exceeds size limit")
        is_object=supplied.startswith(b"\x7fELF")
        if not is_object and supplied!=expected:
            raise Problem("ArtifactMismatch","assembly differs from selected MIR","/assembly")
        llvm=next((x for x in ("llvm-objdump-21","llvm-objdump") if shutil.which(x)),None)
        if llvm is None: raise Problem("InvalidEvidence","independent LLVM x86 decoder missing","/decoder")
        with tempfile.TemporaryDirectory(prefix="aura-w4-") as tmp:
            path=Path(tmp); obj=path/"out.o"
            (path/"input.s").write_bytes(expected)
            run(["as","-L","--64","-o","out.o","input.s"],tmp)
            raw=obj.read_bytes()
            if is_object and raw!=supplied:
                raise Problem("ArtifactMismatch","object differs from independently assembled MIR","/object")
            nm=run(["nm","-an","out.o"],tmp)
            names={parts[2]:int(parts[0],16) for line in nm.splitlines()
                   if len(parts:=line.split())==3 and re.fullmatch(r"[0-9a-f]+",parts[0])}
            listing=run(["objdump","-dz","-j",".text","--no-show-raw-insn","-Mintel","out.o"],tmp)
            independent=run([llvm,"-d","-z","--no-show-raw-insn","--x86-asm-syntax=intel","--section=.text","out.o"],tmp)
            reloc_text=run(["objdump","-r","-j",".text","out.o"],tmp)
            rels={}
            for line in reloc_text.splitlines():
                hit=re.fullmatch(r"\s*([0-9a-f]+)\s+(R_X86_64_\w+)\s+(\w+)([-+]0x[0-9a-f]+)?\s*",line)
                if hit:
                    a,kind,dest,add=hit.groups(); rels[int(a,16)]=(kind,dest,int(add,0) if add else 0)
            decoded=check_decoded(m,listing,names,rels,"GNU")
            other=check_decoded(m,independent,names,rels,"LLVM")
            if [r[0] for r in decoded]!=[r[0] for r in other]:
                raise Problem("DecodeMismatch","decoder byte offsets disagree","/.text")
            run(["objcopy","--dump-section",".text=text.bin","out.o"],tmp)
            machine=(path/"text.bin").read_bytes()
            if m["statics"]:
                run(["objcopy","--dump-section",".rodata=data.bin","out.o"],tmp)
                data=(path/"data.bin").read_bytes()
                for d in m["statics"]:
                    start=names[d["symbol"]]
                    if start%d["alignment"] or data[start:start+d["size"]].hex()!=d["bytes"]:
                        raise Problem("InvalidStatic","object data or alignment differs",actual=d["symbol"])
            return {"status":"Accepted","mirHash":m["mirHash"],"instructions":len(decoded),"textBytes":len(machine),
                    "textHash":hashlib.sha256(machine).hexdigest(),"objectHash":hashlib.sha256(raw).hexdigest(),
                    "assemblyHash":hashlib.sha256(expected).hexdigest(),"relocations":len(rels),
                    "tools":["GNU as","GNU objdump",llvm],
                    "fragment":[{"offset":a,"mnemonic":mn,"operands":o} for a,mn,o in decoded[:24]]}
    except ERRORS as exc:
        return problem(exc).report()
