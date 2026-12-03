"""Lower checked function values through real machine addresses and generate SysV adapters."""
import json
from pathlib import Path
import re
import subprocess

from allocation_link import command
from frontend import Diagnostic
from machine_abi import PRIVATE, SYSV, align
from publication import file_hash
from structured_backend import asm_name

PREFIX="aura_r14_abi_"
SAVED=("rbx","r12","r13","r14","r15")


def symbol(kind,name):
    return PREFIX+kind+"_"+name


def symbols(plan):
    f=plan.get("foreign",{})
    return ({symbol("addr",k) for k in f.get("bindings",{})} |
            {symbol("invoke",k) for k in f.get("signatures",{})})


def expression(fn,expr,dest):
    if not isinstance(expr,list) or not expr or not isinstance(expr[0],str):
        return False
    op,*args=expr
    out=f"{dest}(%rbp)"
    if op=="fn.addr":
        fn.emit("call "+symbol("addr",args[0]),f"movq %rax,{out}")
    elif op=="fn.null":
        fn.emit(f"movq $0,{out}")
    elif op=="fn.isNull":
        v=fn.value(args[0])
        fn.emit(f"cmpq $0,{v}(%rbp)","sete %al",f"movb %al,{out}")
    elif op=="fn.call":
        target,sig,*values=args
        slots=[fn.value(arg) for arg in [target,*values]]
        table=fn.slot(len(slots))
        for i,s in enumerate(slots):
            fn.emit(f"leaq {s}(%rbp),%rax",f"movq %rax,{table+i*8}(%rbp)")
        fn.emit(f"leaq {out},%rdi",f"leaq {table}(%rbp),%rsi","call "+symbol("invoke",sig))
    elif op=="abi.bits":
        typ,*values=args
        for i,v in enumerate(values):
            slot=fn.value(v)
            fn.emit(f"movq {slot}(%rbp),%rax", f"movl %eax,{out}" if typ=="F32Bits" else
                    f"movq %rax,{dest+i*8}(%rbp)")
    elif op=="abi.word":
        val,index=args
        src=fn.value(val)+index*8
        fn.emit(f"movq {src}(%rbp),%rax",f"movl %eax,{out}" if fn.type_of(val)=="F32Bits" else f"movq %rax,{out}")
    else:
        return False
    return True


class Frame:
    def __init__(self,name):
        self.name=name
        self.lines=[]
        self.size=0

    def slot(self,size=8):
        self.size=align(self.size+max(size,8),16)
        if self.size>(1<<31)-32:
            raise Diagnostic("FrameDisplacementLimit",self.name,"backend","semantic")
        return -self.size

    def emit(self,*lines):
        self.lines.extend(lines)

    def copy(self,src,dst,n):
        self.emit(f"leaq {src},%rsi",f"leaq {dst},%rdi",f"movq ${n},%rcx","rep movsb")

    def finish(self,stack=0):
        name=self.name
        return [".text",f".globl {name}",f".type {name},@function",name+":",
                "pushq %rbp","movq %rsp,%rbp",f"subq ${align(self.size+stack,16)},%rsp",
                *self.lines,"leave","ret",f".size {name},.-{name}"]


def transfer(f,regs,slot,incoming):
    for off,reg,size in regs:
        instr="movdqu" if size==16 else "movq"
        mem=f"{slot+off}(%rbp)"
        pair=f"%{reg},{mem}" if incoming else f"{mem},%{reg}"
        f.emit(instr+" "+pair)


def widen(f,t,slot):
    # Interoperate with C compilers that expect signed/unsigned narrow scalars
    # extended in argument registers. Other aggregate bytes follow their layout.
    load={"I8":"movsbq","U8":"movzbq","Bool":"movzbq","I16":"movswq","U16":"movzwq",
          "I32":"movslq","U32":"movl"}.get(t)
    if load:
        f.emit(f"{load} {slot}(%rbp),"+("%eax" if load=="movl" else "%rax"),
               f"movq %rax,{slot}(%rbp)")


def callable_symbol(target,sig):
    if target.get("import") or sig["abi"]==PRIVATE:
        return target["symbol"]
    return symbol("callback",target["id"])


def thunk_out(plan,sig):
    """Private result/argument table to integer/SSE/stack parameters of an indirect callee."""
    types=plan["types"]
    bindings=plan["foreign"]["bindings"]
    conv=sig["convention"]
    f=Frame(symbol("invoke",sig["id"]))
    out,argv,callee=f.slot(),f.slot(),f.slot()
    f.emit(f"movq %rdi,{out}(%rbp)",f"movq %rsi,{argv}(%rbp)","movq (%rsi),%rax","movq (%rax),%rax",
           "testq %rax,%rax","jz .Lr14_badfn",f"movq %rax,{callee}(%rbp)")
    eligible=[t for t in bindings.values() if t["signature"]==sig["id"]]
    ok=".Ltarget_"+sig["id"]
    for t in eligible:
        f.emit(f"leaq {callable_symbol(t,sig)}(%rip),%r10","cmpq %r10,%rax",f"je {ok}")
    f.emit("jmp .Lr14_badfn",ok+":")
    if sig["abi"]==PRIVATE:
        f.emit(f"movq {argv}(%rbp),%rsi","addq $8,%rsi",f"movq {out}(%rbp),%rdi",f"call *{callee}(%rbp)")
        return f.finish()
    # Stage all arguments before assigning registers, including the entire stack spill area.
    saved={r:f.slot() for r in SAVED}
    for r,s in saved.items():
        f.emit(f"movq %{r},{s}(%rbp)")
    staged=[]
    grants=[]
    for i,a in enumerate(conv["args"]):
        t=a["type"]
        d=types[t]
        temp=f.slot(a["bytes"])
        staged.append(temp)
        f.emit(f"movq {argv}(%rbp),%rax",f"movq {(i+1)*8}(%rax),%r10")
        if d["kind"]=="reference":
            e=types[d["element"]]
            f.emit(f"cmpq ${e['size']},8(%r10)","jb .Lr14_badborrow","movq (%r10),%rax",
                   "testq %rax,%rax","jz .Lr14_badborrow",f"testq ${e['align']-1},%rax","jnz .Lr14_badborrow",
                   f"movq %rax,{temp}(%rbp)")
        else:
            if a["bytes"]%8:
                f.emit(f"movq $0,{temp+a['bytes']//8*8}(%rbp)")
            f.copy("(%r10)",f"{temp}(%rbp)",a["bytes"])
            widen(f,t,temp)
        if "stack" in a:
            f.copy(f"{temp}(%rbp)",f"{a['stack']}(%rsp)",a["bytes"])
        if d["kind"]=="fnptr":
            grants.append((temp,d["signature"]))
    def lease(temp,s,delta,label):
        nested=plan["foreign"]["signatures"][s]
        if nested["abi"]!=SYSV:
            return
        for idx,t in enumerate(bindings.values()):
            if t["signature"]==s and not t.get("import"):
                skip=f".Llease_{sig['id']}_{label}_{idx}_{abs(temp)}"
                f.emit(f"leaq {callable_symbol(t,nested)}(%rip),%rax",f"cmpq %rax,{temp}(%rbp)",f"jne {skip}",
                       f"{delta}q {symbol('live',t['id'])}(%rip)",skip+":")
    for temp,s in grants:
        lease(temp,s,"inc","open")
    # A direct fn.call on an AURA-exported address also borrows its callback gate.
    lease(callee,sig["id"],"inc","direct")
    if conv["sret"]:
        f.emit(f"movq {out}(%rbp),%rdi")
    for arg,slot in zip(conv["args"],staged):
        transfer(f,arg.get("registers",[]),slot,False)
    f.emit(f"call *{callee}(%rbp)")
    res=sig["result"]
    returned=f.slot(types[res]["size"])
    if not conv["sret"]:
        transfer(f,conv["resultRegisters"],returned,True)
    f.emit("pushfq","popq %r10","testq $1024,%r10","jnz .Lr14_badabi")
    for r,s in saved.items():
        f.emit(f"cmpq {s}(%rbp),%{r}","jne .Lr14_badabi")
    lease(callee,sig["id"],"dec","done")
    for temp,s in grants:
        lease(temp,s,"dec","close")
    if res=="Unit":
        f.emit(f"movq {out}(%rbp),%rax","movb $0,(%rax)")
    elif not conv["sret"]:
        f.emit(f"movq {out}(%rbp),%r10")
        f.copy(f"{returned}(%rbp)","(%r10)",types[res]["size"])
    return f.finish(conv["stackBytes"])


def thunk_in(plan,target,sig):
    types=plan["types"]
    conv=sig["convention"]
    dest=asm_name(target["function"])
    name=target["symbol"]
    if sig["abi"]==PRIVATE:
        return [".text",f".globl {name}",f".type {name},@function",name+":",f"jmp {dest}",f".size {name},.-{name}"]
    f=Frame(name)
    # Capture all incoming register classes before using rdi/rsi/rcx for a memory copy.
    result=sig["result"]
    out=f.slot(types[result]["size"])
    hidden=f.slot()
    if conv["sret"]:
        f.emit(f"movq %rdi,{hidden}(%rbp)")
    slots=[]
    table=f.slot(8*len(sig["params"]))
    refs=[]
    for a in conv["args"]:
        typ=a["type"]
        pos=f.slot(types[typ]["size"])
        slots.append(pos)
        transfer(f,a.get("registers",[]),pos,True)
    for i,(a,pos) in enumerate(zip(conv["args"],slots)):
        if "stack" in a:
            f.copy(f"{16+a['stack']}(%rbp)",f"{pos}(%rbp)",a["bytes"])
        d=types[a["type"]]
        if d["kind"]=="reference":
            elem=types[d["element"]]
            f.emit(f"movq {pos}(%rbp),%rax","testq %rax,%rax","jz .Lr14_badborrow",
                   f"testq ${elem['align']-1},%rax","jnz .Lr14_badborrow",
                   f"movq ${elem['size']},{pos+8}(%rbp)",f"movq $0,{pos+16}(%rbp)")
            for j,(prior,n,mut) in enumerate(refs):
                if mut or d["mutable"]:
                    ok=f".Ldisjoint_{name}_{i}_{j}"
                    # Subtraction avoids wraparound near the very top of the address space.
                    f.emit(f"movq {prior}(%rbp),%r10","cmpq %r10,%rax",f"jb {ok}_before",
                           "movq %rax,%r11","subq %r10,%r11",f"cmpq ${n},%r11","jb .Lr14_badborrow",
                           f"jmp {ok}",ok+"_before:","subq %rax,%r10",f"cmpq ${elem['size']},%r10",
                           "jb .Lr14_badborrow",ok+":")
            refs.append((pos,elem["size"],d["mutable"]))
        f.emit(f"leaq {pos}(%rbp),%rax",f"movq %rax,{table+i*8}(%rbp)")
    if types[result]["size"]%8:
        f.emit(f"movq $0,{out+types[result]['size']//8*8}(%rbp)")
    f.emit(f"leaq {out}(%rbp),%rdi",f"leaq {table}(%rbp),%rsi","call "+dest)
    if conv["sret"]:
        f.emit(f"movq {hidden}(%rbp),%r10")
        f.copy(f"{out}(%rbp)","(%r10)",types[result]["size"])
        f.emit("movq %r10,%rax")
    else:
        widen(f,result,out)
        transfer(f,conv["resultRegisters"],out,False)
    gate=symbol("live",target["id"])
    return [*f.finish(),".bss",".balign 8",gate+":",".quad 0",".text",callable_symbol(target,sig)+":",
            f"cmpq $0,{gate}(%rip)","je .Lr14_badfn",f"jmp {name}"]


def assembly(plan):
    registry=plan["foreign"]
    lines=[]
    for sig in registry["signatures"].values():
        lines.extend(thunk_out(plan,sig))
    for target in registry["bindings"].values():
        sig=registry["signatures"][target["signature"]]
        addr=symbol("addr",target["id"])
        lines.extend([".text",f".globl {addr}",f".type {addr},@function",addr+":",
                      f"leaq {callable_symbol(target,sig)}(%rip),%rax","ret",f".size {addr},.-{addr}"])
        if not target.get("import"):
            lines.extend(thunk_in(plan,target,sig))
    for label,code in (("badfn",71),("badborrow",70),("badabi",74)):
        lines.extend([".text",".Lr14_"+label+":",f"movl ${code},%edi","movl $60,%eax","syscall","ud2"])
    lines.append('.section .note.GNU-stack,"",@progbits')
    return "\n".join(lines)+"\n"


def failure(detail):
    raise Diagnostic("IncompatibleForeignABI",str(detail),"link","semantic")


def provider_contract(plan):
    registry=plan["foreign"]
    reachable=set()
    def visit(t):
        if t in reachable:
            return
        reachable.add(t)
        d=plan["types"][t]
        if "element" in d:
            visit(d["element"])
        for _,ft in d.get("fields",[]):
            visit(ft)
    for sig in registry["signatures"].values():
        for t in [sig["result"],*sig["params"]]:
            visit(t)
    return {"imports":{t["symbol"]:t["signature"] for t in registry["bindings"].values() if t.get("import")},
            "signatures":{k:{p:v for p,v in s.items() if p!="convention"} for k,s in registry["signatures"].items()},
            "layouts":{k:{p:d[p] for p in ("size","align","fields","offsets","representation")}
                       for k,d in plan["types"].items() if k in reachable and d["kind"]=="record"}}


def objects(plan,work,tools,provider_path):
    registry=plan.get("foreign",{})
    if not registry.get("signatures"):
        if provider_path:
            failure("unexpected foreign provider")
        return [],[],{}
    files=[]
    sources=[]
    receipt={}
    expected=provider_contract(plan)
    imports=set(expected["imports"])
    if imports or provider_path:
        if not provider_path:
            failure("owner provider required")
        path=Path(provider_path).resolve()
        try:
            owner=json.loads(path.read_bytes())
            if set(owner)!={"format","object","objectHash","contract"} or owner["format"]!="AURA.Core1.MachineProvider/1":
                failure("provider manifest")
            if owner["contract"]!=expected:
                failure("foreign declarations or layout differ")
            n=owner["object"]
            if not isinstance(n,str) or not re.fullmatch(r"[A-Za-z0-9_-]+\.o",n):
                failure("provider object name")
            obj=(path.parent/n).resolve(strict=True)
            if obj.parent!=path.parent or owner["objectHash"]!=file_hash(obj):
                failure("provider object hash")
            # Pin bytes before examination and link the exact copy.
            local=work/"machine-foreign.o"
            local.write_bytes(obj.read_bytes())
            if file_hash(local)!=owner["objectHash"]:
                failure("provider changed while reading")
            nm=tools["nm"]
            raw=local.read_bytes()[:20]
            if len(raw)<20 or raw[:6]!=b"\x7fELF\x02\x01" or raw[16:20]!=b"\x01\x00\x3e\x00":
                failure("expected ELF64 x86-64 ET_REL")
            definitions=[line.split()[:2] for line in command([nm,"-g","--defined-only","-P",local],work).splitlines()]
            if {n for n,k in definitions}!=imports or any(k!="T" for n,k in definitions):
                failure("provider definitions differ from imported functions")
            undef={line.split()[0] for line in command([nm,"-u","-P",local],work).splitlines()}
            exports={b["symbol"] for b in registry["bindings"].values() if "function" in b}
            if not undef<=exports:
                failure("undeclared provider dependency")
            files.append(local)
            receipt={"provider":file_hash(local),"declaration":file_hash(path)}
        except (OSError,TypeError,ValueError,KeyError,subprocess.SubprocessError) as exc:
            failure(exc)
    src=work/"machine-abi.s"
    src.write_text(assembly(plan),encoding="ascii")
    sources.append(src)
    bridge=work/"machine-abi.o"
    command([tools["as"],"--64",src,"-o",bridge],work)
    files.append(bridge)
    receipt["adapterSource"]=file_hash(src)
    receipt["conventions"]={k:s["convention"] for k,s in registry["signatures"].items()}
    return files,sources,receipt
