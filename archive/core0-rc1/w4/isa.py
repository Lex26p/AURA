"""AURA x86-64 integer profile. Only typed, closed operand forms may reach GNU as."""
import json
import re
from pathlib import Path
from w3.wire import Problem

PROFILE = "x86-64.core0-int/1"
ABI = "linux-sysv-amd64.aura/1"
VERSION = 1
CALLER = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
REG = {}
for aliases in (("rax","eax","ax","al"),("rbx","ebx","bx","bl"),("rcx","ecx","cx","cl"),
                ("rdx","edx","dx","dl"),("rsi","esi","si","sil"),("rdi","edi","di","dil"),
                ("rsp","esp","sp","spl"),("rbp","ebp","bp","bpl"),
                *((f"r{i}", f"r{i}d", f"r{i}w", f"r{i}b") for i in range(8,16))):
    for name, width in zip(aliases, (64,32,16,8)):
        REG[name] = (aliases[0], width)
SIZE = {"BYTE":8, "WORD":16, "DWORD":32, "QWORD":64}
IDENT = re.compile(r"(?:aura_[fd]_[a-f0-9]+(?:_[a-f0-9]+)*|\.L[a-zA-Z0-9_]+)\Z")
MEM = re.compile(r"(?:(BYTE|WORD|DWORD|QWORD) PTR )?\[([a-z0-9]+)(?:([+-])([A-Za-z0-9_]+))?\]\Z")
FLAGS = ["CF","PF","AF","ZF","SF","OF"]
CONDITIONS = {"e":["ZF"],"ne":["ZF"],"b":["CF"],"be":["CF","ZF"],"a":["CF","ZF"],
              "ae":["CF"],"s":["SF"],"ns":["SF"]}
# Numerical identities are fixed by this version, independent of spelling in a disassembler.
_CATALOG = json.loads(Path(__file__).with_name("machine-ops-1.json").read_bytes())
if _CATALOG["profile"] != PROFILE or _CATALOG["version"] != VERSION:
    raise ValueError("incorrect machine operation catalog version")
IDS = {row["mnemonic"]: row["id"] for row in _CATALOG["operations"]}
if len(set(IDS.values())) != len(_CATALOG["operations"]) or len(IDS) != len(_CATALOG["operations"]):
    raise ValueError("duplicate machine operation identity")


def symbol(prefix, key):
    if not isinstance(key, (list,tuple)) or len(key) != 3 or not all(isinstance(x,str) and x for x in key):
        raise Problem("InvalidSymbol","qualified symbol identity",actual=key)
    return prefix + "_".join(x.encode("utf8").hex() for x in key)


def function_symbol(key):
    return symbol("aura_f_", key)


def static_symbol(key):
    return symbol("aura_d_", key)


def operand(text):
    if type(text) is not str or len(text)>2048:
        raise Problem("InvalidMachineOperand","bounded Intel operand",actual=text)
    if text in REG:
        r,w=REG[text]
        return {"kind":"reg","name":r,"bits":w}
    if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|[0-9]+)",text):
        n=int(text,0) if "x" in text else int(text)
        if -(1<<63)<=n<(1<<64):
            return {"kind":"imm","value":n}
    if IDENT.fullmatch(text):
        return {"kind":"symbol","name":text}
    m=MEM.fullmatch(text)
    if m:
        width,base,sign,displacement=m.groups()
        if base=="rip":
            if sign=="+" and displacement and IDENT.fullmatch(displacement) and displacement.startswith("aura_d_"):
                return {"kind":"mem","base":"rip","symbol":displacement,"bits":SIZE.get(width,0)}
        elif base in REG and REG[base][1]==64:
            if displacement is None or displacement.isdecimal():
                delta=int(displacement or 0)*(-1 if sign=="-" else 1)
                if -(1<<31)<=delta<(1<<31):
                    return {"kind":"mem","base":base,"offset":delta,"bits":SIZE.get(width,0)}
    raise Problem("InvalidMachineOperand","registered scalar, immediate, symbol or base/displacement address",actual=text)


def describe(mnemonic, operands):
    if mnemonic not in IDS:
        raise Problem("UnsupportedISA","instruction outside x86-64 Core0",actual=mnemonic)
    ops=[operand(x) for x in operands]
    kinds=[o["kind"] for o in ops]
    widths=[o.get("bits",0) for o in ops]
    branch=mnemonic.startswith("j")
    cc=mnemonic.startswith("set")
    if branch or mnemonic=="call":
        legal=kinds==["symbol"]
    elif mnemonic in ("ret","syscall","rep movsb"):
        legal=not ops
    elif mnemonic in ("push","pop"):
        legal=kinds==["reg"] and widths==[64]
    elif cc:
        legal=kinds in (["reg"],["mem"]) and widths==[8]
    elif mnemonic=="lea":
        legal=kinds==["reg","mem"] and widths[0]==64
    elif mnemonic=="movzx":
        legal=kinds in (["reg","reg"],["reg","mem"]) and widths[1] in (8,16) and widths[0]>widths[1]
    elif mnemonic in ("shl","shr"):
        legal=(len(ops)==2 and kinds[0] in ("reg","mem") and widths[0] in (8,16,32,64)
               and (kinds[1]=="imm" and 0<=ops[1]["value"]<=255 or operands[1]=="cl"))
    elif mnemonic=="imul":
        legal=(len(ops) in (2,3) and kinds[0]=="reg" and kinds[1] in ("reg","mem","imm")
               and widths[0] in (16,32,64) and (widths[1] in (0,widths[0]))
               and (len(ops)==2 or (kinds[1]!="imm" and kinds[2]=="imm")))
    else:
        legal=(len(ops)==2 and kinds[0] in ("reg","mem") and kinds[1] in ("reg","mem","imm")
               and kinds!=["mem","mem"] and widths[0] in (8,16,32,64)
               and (kinds[1]=="imm" or widths[0]==widths[1]))
    if not legal:
        raise Problem("InvalidMachineOperand","operand form/width for "+mnemonic,expected=mnemonic,actual=operands)
    reads=set(); writes=set(); memory=[]; read_flags=[]; write_flags=[]
    dest=mnemonic not in ("cmp","test","push","call") and not branch and bool(ops)
    read_old=mnemonic in ("add","sub","xor","shl","shr","imul") and len(ops)!=3
    sources=[]; results=[]
    for i,op in enumerate(ops):
        get=i!=0 or not dest or read_old
        put=i==0 and dest
        if get: sources.append(i)
        if put: results.append(i)
        if op["kind"]=="reg":
            if get: reads.add(op["name"])
            if put: writes.add(op["name"])
        if op["kind"]=="mem":
            reads.add(op["base"])
            if mnemonic!="lea":
                if get: memory.append({"access":"read","operand":i,"bits":widths[i]})
                if put: memory.append({"access":"write","operand":i,"bits":widths[i]})
    if mnemonic in ("push","pop","call","ret"):
        reads.add("rsp"); writes.add("rsp")
        memory.append({"access":"write" if mnemonic in ("call","push") else "read","implicit":"stack","bits":64})
    if mnemonic=="call":
        # Conservative SysV interface footprint. The exact live argument subset is in the call plan.
        reads.update(("rdi","rsi","rdx","rcx","r8","r9"))
        writes.update(CALLER); write_flags=FLAGS.copy()
    if mnemonic=="ret":
        reads.add("rax")  # maximum return-channel footprint, also covers hidden pointer returns
    if mnemonic=="syscall":
        reads.update(("rax","rdi","rsi","rdx")); writes.update(("rax","rcx","r11"))
        memory.append({"access":"external","implicit":"linux-syscall"})
    if mnemonic=="rep movsb":
        reads.update(("rcx","rsi","rdi")); writes.update(("rcx","rsi","rdi")); read_flags=["DF"]
        memory.extend([{"access":"read","implicit":"rsi","bits":8},{"access":"write","implicit":"rdi","bits":8}])
    if mnemonic in ("cmp","test","add","sub","imul","xor","shr","shl"):
        write_flags=FLAGS.copy()  # includes flags invalidated rather than available as predicates
    if cc or (branch and mnemonic!="jmp"):
        read_flags=CONDITIONS[mnemonic[3:] if cc else mnemonic[1:]]
    return {"opID":IDS[mnemonic],"version":VERSION,"operandTypes":ops,"widths":widths,
            "sources":sources,"results":results,"reads":sorted(reads),"writes":sorted(writes),
            "flagsRead":read_flags,"flagsClobbered":write_flags,"memory":memory,
            "condition":mnemonic[1:] if branch and mnemonic!="jmp" else mnemonic[3:] if cc else "always"}
