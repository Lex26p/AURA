"""Independent saved-artifact checks for MIR/assembly, ET_REL and static linked images."""
from collections import Counter
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from .common import Issue, parse, sha, wire
from .decoder import decode, REG_WIDTH, BRANCH, SET
from .image import read, need

ROOT=Path(__file__).resolve().parents[1]
CATALOG={r["mnemonic"]:r["id"] for r in json.loads((ROOT/"w4/machine-ops-1.json").read_bytes())["operations"]}
BOOT=bytes.fromhex("31ed4883e4f0fce8000000000fb6f8b83c0000000f05")
FLAGSET={"CF","PF","AF","ZF","SF","OF"}
CONDFLAGS={"e":{"ZF"},"ne":{"ZF"},"b":{"CF"},"ae":{"CF"},"be":{"CF","ZF"},"a":{"CF","ZF"},"s":{"SF"}}
GPR=("rbx","r12","r13","r14","r15")


def file_bytes(files,name):
    if name not in files: raise Issue("MissingMachineEvidence",name,status="Unknown")
    raw=files[name]
    if not isinstance(raw,bytes):raise Issue("MachineInput",name)
    if len(raw)>64<<20:raise Issue("ResourceLimit",name,status="Unknown")
    return raw


def compact(s):
    return re.sub(r"\s+","",s.lower())


def tokens(text):
    return [line.strip() for line in text.splitlines() if line.strip()]


def parse_assembly(raw, ids):
    """Recognize a closed GNU directive subset; never send submitted assembly to a tool."""
    try: lines=tokens(raw.decode("ascii"))
    except UnicodeError: raise Issue("AssemblySyntax","invalid encoding")
    head=["# AURA MIR/1 "+ids["mirHash"],"# OIR "+ids["oirHash"],"# revision "+ids["revision"],".intel_syntax noprefix",".text"]
    need(lines[:5]==head and lines[-1]=='.section .note.GNU-stack,"",@progbits',"AssemblyIdentity","headers or stack note")
    functions={}; statics={}; index=5; area=".text"
    while index<len(lines)-1:
        s=lines[index]
        if s in (".text",".section .rodata"):
            area=s;index+=1;continue
        alignment=1
        if area==".section .rodata":
            need(re.fullmatch(r"\.balign [1248]",s),"AssemblyData","Core0 alignment")
            alignment=int(s.split()[1]);index+=1;s=lines[index]
        name=s.removeprefix(".globl ")
        need(s==".globl "+name and re.fullmatch(r"aura_[fd]_[0-9a-f_]+",name)
             and name not in functions and name not in statics,"AssemblySymbol",s)
        index+=1
        if area==".text":
            need(lines[index:index+2]==[".type "+name+", @function",name+":"],"AssemblySymbol",name)
            index+=2;blocks=[];functions[name]=blocks
            while index<len(lines) and not lines[index].startswith(".size "):
                line=lines[index];index+=1
                if line.endswith(":"):
                    label=line[:-1]
                    need(re.fullmatch(r"\.L[a-zA-Z0-9_]+",label),"AssemblySymbol",label)
                    blocks.append((label,[]));continue
                need(blocks and not line.startswith((".","#")),"AssemblySyntax",line)
                parts=line.split(None,1)
                if line=="rep movsb": mn,ops="rep movsb",()
                else: mn,ops=parts[0],tuple(op.strip() for op in parts[1].split(",")) if len(parts)==2 else ()
                need(mn in CATALOG,"MachineOperation",mn)
                blocks[-1][1].append((mn,ops))
        else:
            need(lines[index:index+3]==[".hidden "+name,".type "+name+", @object",name+":"],"AssemblySymbol",name)
            index+=3;content=bytearray()
            while lines[index].startswith(".byte "):
                for word in lines[index][6:].split(","):
                    need(re.fullmatch(r"0x[0-9a-f]{2}",word.strip()),"AssemblyData",word)
                    content.append(int(word,16))
                index+=1
            statics[name]=(alignment,bytes(content))
        need(lines[index]==".size "+name+", .-"+name,"AssemblySymbol","extent for "+name)
        index+=1
        if name in statics and not statics[name][1]:
            need(lines[index]==".byte 0","AssemblyData","backing of zero-length static")
            index+=1
    return functions,statics


def canonical_reg(name):
    if name.startswith("r") and name[-1] in "bwd" and name[1:-1].isdigit():return name[:-1]
    for g in ("ax","bx","cx","dx"):
        if name in (g,"e"+g,"r"+g,g[0]+"l"):return "r"+g
    for g in ("si","di","sp","bp"):
        if name in (g,"e"+g,"r"+g,g+"l"):return "r"+g
    return name


def physical_operand(text):
    if text in REG_WIDTH: return {"kind":"reg","name":canonical_reg(text),"bits":REG_WIDTH[text]}
    m=re.fullmatch(r"(?:(BYTE|WORD|DWORD|QWORD) PTR )?\[(r[a-z0-9]+)(?:([+-])([A-Za-z0-9_]+))?\]",text)
    if m:
        w,base,sign,off=m.groups()
        bits={None:0,"BYTE":8,"WORD":16,"DWORD":32,"QWORD":64}[w]
        if base=="rip" and sign=="+" and off and off.startswith("aura_d_"):
            return {"kind":"mem","base":base,"symbol":off,"bits":bits}
        need(REG_WIDTH.get(base)==64 and (off is None or off.isdecimal()),"MachineOperand",text)
        return {"kind":"mem","base":base,"offset":(-1 if sign=="-" else 1)*int(off or 0),"bits":bits}
    if re.fullmatch(r"-?(0x[0-9a-f]+|[0-9]+)",text):
        return {"kind":"imm","value":int(text,0)}
    need(re.fullmatch(r"(?:\.L[A-Za-z0-9_]+|aura_[fd]_[0-9a-f_]+)",text),"MachineOperand",text)
    return {"kind":"symbol","name":text}


def assembly(manifest,files):
    mir=parse(file_bytes(files,"module.mir"))
    for k in ("mirHash","oirHash","revision"):need(mir[k]==manifest[k],"AssemblyIdentity",k)
    fs,ds=parse_assembly(file_bytes(files,"module.s"),mir)
    expected={}; count=0
    for f in mir["functions"]:
        blocks=[]; expected[f["symbol"]]=blocks
        frame=f["plan"]["frameBytes"]
        need(frame%16==0 and 0<=frame<=1048576,"MachineABI","fixed 16-byte-aligned frame")
        entry=f["blocks"][0]
        need(entry["role"]=="prologue","MachineABI","machine entry")
        saved=f["plan"]["saved"]
        need(set(saved)<=set(GPR),"MachineABI","nonvolatile register class")
        save_ops={("mov",(f"QWORD PTR [rbp-{f['plan']['slots'][slot]['offset']}]",reg)) for reg,slot in saved.items()}
        restore_ops={("mov",tuple(reversed(t))) for _,t in save_ops}
        returns=0
        for b in f["blocks"]:
            seq=[];blocks.append((b["label"],seq))
            for i,n in enumerate(b["instructions"]):
                mn=n["mnemonic"];op=tuple(n["operands"]);node=n["id"];count+=1
                need(CATALOG.get(mn)==n["opID"] and n["version"]==1,"MachineOperation",node)
                need(n["origin"]["machineOp"]==n["opID"] and n["origin"]["mirNode"]==node==b["label"]+"."+str(i)
                     and n["origin"]["oirNode"]==n["dependencyRef"] and n["origin"]["sourceBlock"]==b["sourceBlock"],
                     "MachineOrigin",node)
                meta=[physical_operand(s) for s in op]
                need(meta==n["operandTypes"] and [o.get("bits",0) for o in meta]==n["widths"],"MachineOperand",node)
                cc=mn[3:] if mn in SET else mn[1:] if mn in BRANCH-{"call","jmp"} else None
                reads=CONDFLAGS[cc] if cc else {"DF"} if mn=="rep movsb" else set()
                writes=FLAGSET if mn in ("cmp","test","add","sub","imul","xor","shl","shr","call") else set()
                need(set(n["flagsRead"])==reads and set(n["flagsClobbered"])==writes,"MachineFlags",node)
                seq.append((mn,op))
            if b["role"]=="prologue":
                header=[("push",("rbp",)),("mov",("rbp","rsp"))]+([("sub",("rsp",str(frame)))] if frame else [])
                need(seq[:len(header)]==header and save_ops<=set(seq),"MachineABI","frame entry and register saves")
            if b["role"]=="epilogue":
                returns+=1
                need(seq[-3:]==[("mov",("rsp","rbp")),("pop",("rbp",)),("ret",())] and
                     set(seq[:-3])==restore_ops and len(seq[:-3])==len(restore_ops),"MachineABI","frame exit and restores")
        need(returns==1,"MachineABI","unique epilogue")
    need(list(fs)==list(expected) and fs==expected,"AssemblyInstruction","ordered functions, labels, machine operands and operations")
    need(ds=={d["symbol"]:(d["alignment"],bytes.fromhex(d["bytes"])) for d in mir["statics"]},
         "AssemblyData","read-only bytes, labels and alignments")
    need(mir["mirHash"]==sha(b"aura:mir:1\0"+wire({k:v for k,v in mir.items() if k!="mirHash"})),
         "AssemblyIdentity","MIR domain digest")
    need(sha(file_bytes(files,"module.s"))==manifest["assemblyHash"],"AssemblyIdentity","saved assembly digest")
    return mir,fs,ds,count


def render_gnu(raw):
    exe=shutil.which("objdump")
    if not exe:raise Issue("DecoderUnavailable","GNU objdump",status="Unknown")
    try:
        with tempfile.TemporaryDirectory(prefix="aura-w6-decode-") as td:
            p=Path(td)/"section.bin";p.write_bytes(raw)
            cmd=[exe,"-D","-z","-b","binary","-m","i386:x86-64","-M","intel","--no-show-raw-insn",str(p)]
            proc=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,
                                env={"LC_ALL":"C","PATH":os.defpath})
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise Issue("DecoderUnavailable","GNU reference decoder: "+str(exc),status="Unknown") from exc
    if proc.returncode or len(proc.stdout)>64<<20:raise Issue("DecoderUnavailable","GNU disassembly",status="Unknown")
    result=[]
    for line in proc.stdout.decode("ascii").splitlines():
        m=re.match(r"^\s*([a-f0-9]+):\s+([^\s]+)\s*(.*)$",line)
        if not m:continue
        addr,mn,args=m.groups();addr=int(addr,16);args=args.split("#")[0].strip()
        if mn in ("rep","repz"):
            normalized=compact(args).replace("es:[rdi]","[rdi]").replace("ds:[rsi]","[rsi]")
            if normalized not in ("movsbyteptr[rdi],byteptr[rsi]","movsbbyteptr[rdi],byteptr[rsi]"):
                raise Issue("DecoderUnavailable","unqualified repeated string form",status="Unknown")
            mn="rep movsb";ops=()
        else:
            mn={"movabs":"mov","sal":"shl","jz":"je","jnz":"jne"}.get(mn,mn)
            if mn not in CATALOG:raise Issue("UnsupportedMachineEncoding","GNU: "+mn,status="Unknown")
            ops=tuple(x.strip() for x in args.split(",")) if args else ()
            if mn in BRANCH:ops=("@"+str(int(ops[0],16)),)
        result.append((addr,mn,ops))
    return result


def operands_equal(mn,actual,expected):
    def normal(value):
        v=compact(value).replace("ds:","")
        v=re.sub(r"0x[0-9a-f]+",lambda m:str(int(m[0],16)),v)
        # GNU renders some signed RIP displacements in host-width hexadecimal.
        def signed_disp(match):
            n=int(match[1])
            return (str(n-(1<<64)) if (1<<63)<=n<1<<64 else "+"+str(n))+"]"
        v=re.sub(r"\+([0-9]+)\]",signed_disp,v).replace("+0]","]")
        if mn=="lea" and "[" in v:v=v[v.index("["):]
        return v
    def expand(ops):
        s=[normal(x) for x in ops]
        if mn=="imul" and len(s)==2 and re.fullmatch(r"-?[0-9]+",s[1]):s.insert(1,s[0])
        if s:
            w=REG_WIDTH.get(s[0],next((b for word,b in (("byteptr",8),("wordptr",16),("dwordptr",32),("qwordptr",64)) if s[0].startswith(word)),0))
            if w and re.fullmatch(r"-?[0-9]+",s[-1]):s[-1]=str(int(s[-1])%(1<<w))
        return s
    return expand(actual)==expand(expected)


def dual(raw):
    local=decode(raw)
    if not raw:return local
    reference=render_gnu(raw)
    if len(reference)!=len(local):raise Issue("DecoderDisagreement","different instruction counts",status="Unknown")
    for a,(pos,mn,ops) in zip(local,reference):
        if (a.offset,a.mnemonic)!=(pos,mn) or not operands_equal(mn,a.operands,ops):
            raise Issue("DecoderDisagreement",f"offset {pos}: {a.mnemonic} {a.operands} / {mn} {ops}",status="Unknown")
    return local



def symbols_for_object(raw,functions,statics):
    sections,syms,rels,_,_=read(raw,1)
    used=set(); frames=Counter(); forms=Counter(); cursor=0
    machine=dual(sections[".text"]["data"])
    seen=set()
    for name,blocks in functions.items():
        first=cursor
        start=machine[cursor].offset if cursor<len(machine) else len(sections[".text"]["data"])
        for label,ops in blocks:
            off=machine[cursor].offset if cursor<len(machine) else len(sections[".text"]["data"])
            need(syms.get(label)==(".text",off,0,0,0,0),"MachineSymbol",label)
            seen.add(label)
            for mn,expected in ops:
                need(cursor<len(machine),"MachineInstruction","missing instruction at "+label)
                ins=machine[cursor];cursor+=1
                context=f"{label}+{ins.offset-off}"
                need(ins.mnemonic==mn,"MachineInstruction",context+" expected "+mn+", got "+ins.mnemonic)
                want=list(expected)
                for i,value in enumerate(expected):
                    symbol=None
                    if mn=="call":symbol=value
                    elif "[rip+" in value:symbol=value.split("[rip+",1)[1][:-1]
                    if symbol:
                        key=(".text",ins.displacement)
                        relocation=rels.get(key)
                        need(relocation is not None and relocation[1:]==(symbol,-4) and
                             (relocation[0] in (2,4) if mn=="call" else relocation[0]==2),
                             "MachineRelocation",context+" expected reference to "+symbol)
                        need(ins.displacement is not None and sections[".text"]["data"][ins.displacement:ins.displacement+4]==bytes(4),
                             "MachineRelocation","nonzero or missing RELA placeholder")
                        used.add(key)
                        want[i]="@"+str(ins.end) if mn=="call" else value.replace("rip+"+symbol,"rip")
                    elif mn in BRANCH:
                        dest=syms.get(value)
                        need(dest is not None and dest[0]==".text","MachineBranch",value)
                        want[i]="@"+str(dest[1])
                need(operands_equal(mn,ins.operands,want),"MachineOperand",context+f" expected {want}, got {ins.operands}")
                forms[mn+":"+(",".join("target" if a.startswith("@") else "mem" if "[" in a else
                                        "r"+str(REG_WIDTH[a]) if a in REG_WIDTH else "imm" for a in ins.operands))]+=1
        end=machine[cursor-1].end if cursor>first else start
        need(syms.get(name)==(".text",start,end-start,1,2,0),"MachineSymbol",name)
        seen.add(name);frames[name]=end-start
    need(cursor==len(machine),"MachineInstruction","unclaimed instructions in .text")
    need(used==set(rels),"MachineRelocation","unclaimed relocation or wrong offset")
    data=sections.get(".rodata",{}).get("data",b"")
    pos=0
    for n,(alignment,value) in statics.items():
        at=(pos+alignment-1)&-alignment
        need(syms.get(n)==(".rodata",at,len(value),1,1,2),"MachineSymbol",n)
        need(not any(data[pos:at]) and data[at:at+max(1,len(value))]==(value or bytes(1)),"MachineStatic",n)
        pos=at+max(1,len(value));seen.add(n)
    need(pos<=len(data) and not any(data[pos:]) and len(data)-pos<max([1]+[x[0] for x in statics.values()]),
         "MachineStatic","unclaimed .rodata bytes")
    need({n for n,s in syms.items() if s[0]!="UND"}==seen,"MachineSymbol","missing or added symbol definitions")
    need({n for n,s in syms.items() if s[0]=="UND"}<=set(x[1] for x in rels.values()),"MachineSymbol","unused imported symbol")
    return {"instructions":len(machine),"relocations":len(used),"functions":len(frames),"operandForms":dict(forms)}


def boot_object(raw,manifest):
    sections,syms,rels,_,_=read(raw,1)
    entry=manifest["entrySymbol"]; label="aura_build_"+manifest["buildID"].removeprefix("sha256:")
    need(set(sections.get(".text.start",{})) and sections[".text.start"]["data"]==BOOT and not sections[".text"]["size"]
         and not sections.get(".rodata",{}).get("size"),"MachineBootstrap","closed Core0 startup bytes")
    need(syms=={"_start":(".text.start",0,len(BOOT),1,2,0),label:(".text.start",0,0,1,0,2),
                entry:("UND",0,0,1,0,0)},"MachineBootstrap","entry and origin symbol")
    need(len(rels)==1 and rels.get((".text.start",8)) in ((4,entry,-4),(2,entry,-4)),
         "MachineRelocation","startup call to pinned program entry")


def valid_order(m):
    order=m["objectOrder"]
    need(type(order) is list and len(order)==len(set(order)) and set(order)==set(m["objects"]) and
         all(n=="start.o" or re.fullmatch(r"unit[0-9]{4,}\.o",n) for n in order) and
         set(order)=={"start.o",*(u+".o" for u in m["units"])},"MachineObjectSet","ordered W5 unit identities")
    return order


def objects(m,files):
    mir,fs,ds,_=assembly(m,files)
    order=valid_order(m)
    whole=symbols_for_object(file_bytes(files,"module.o"),fs,ds)
    funcs={f["symbol"]:f["id"][:2] for f in mir["functions"]}
    statics={d["symbol"]:d["id"][:2] for d in mir["statics"]}
    groups=set(tuple(v) for v in [*funcs.values(),*statics.values()])
    need(set(tuple(v) for v in m["units"].values())==groups and len(groups)==len(m["units"]),"MachineObjectSet","complete module partition")
    units={}
    for n in order:
        raw=file_bytes(files,n)
        if n=="start.o":
            boot_object(raw,m)
            text=tokens(file_bytes(files,"start.s").decode("ascii"))
            start_label="aura_build_"+m["buildID"][7:]
            want=[".intel_syntax noprefix",'.section .text.start,"ax",@progbits',".globl _start",".type _start,@function",
                  ".globl "+start_label,".hidden "+start_label,start_label+":","_start:","xor ebp, ebp","and rsp, -16",
                  "cld","call "+m["entrySymbol"],"movzx edi, al","mov eax, 60","syscall",".size _start, .-_start",'.section .note.GNU-stack,"",@progbits']
            need(text==want,"MachineBootstrap","startup assembly")
        else:
            key=n[:-2];module=m["units"][key]
            subset={k:v for k,v in fs.items() if funcs[k]==module}
            data={k:v for k,v in ds.items() if statics[k]==module}
            sf,sd=parse_assembly(file_bytes(files,key+".s"),m)
            need(list(sf)==list(subset) and sf==subset and list(sd)==list(data) and sd==data,"AssemblyPartition",key)
            units[n]=symbols_for_object(raw,sf,sd)
    for obj in order:
        need(sha(file_bytes(files,obj))==m["objects"][obj],"MachineObjectIdentity",obj)
    need(sha(file_bytes(files,"module.o"))==m["intermediates"]["module.o"],"MachineObjectIdentity","whole object")
    return {"whole":whole,"units":units,"decoderPair":["W6 restricted byte decoder","GNU objdump"],"startupBytes":len(BOOT)}


def linked(m,files,image):
    order=valid_order(m)
    if not image:raise Issue("MissingMachineEvidence","ELF image",status="Unknown")
    boot_object(file_bytes(files,"start.o"),m)
    obj={n:read(file_bytes(files,n),1) for n in order}
    sec,syms,_,entry,file_syms=read(image,2)
    need(set(file_syms)<=set(order),"MachineSymbol","origin filename in linked symtab")
    need("_start" in syms and m["entrySymbol"] in syms and syms[m["entrySymbol"]][4]==2,
         "MachineEntry","named user entry")
    defs={}; locations={}; checked=0;reloc_count=0
    # Infer each input section's load address from its own named output symbols.
    # Check all symbols agree, then check coverage and order of those actual placements.
    for n,(src,names,_,_,_) in obj.items():
        for symbol,(segment,offset,size,binding,typ,vis) in names.items():
            if segment=="UND":continue
            output=".text" if segment.startswith(".text") else ".rodata"
            got=syms.get(symbol)
            need(symbol not in defs and got is not None and got[0]==output and got[2:]==(size,binding,typ,vis),
                 "MachineSymbol","linked definition "+symbol)
            base=got[1]-offset
            need(locations.setdefault((n,segment),base)==base,"MachineSymbol","inconsistent object section base")
            defs[symbol]=got
    need(defs.keys()==syms.keys(),"MachineSymbol","unexpected executable symbols")
    for target,parts in ((".text",(".text.start",".text")),(".rodata",(".rodata",))):
        out=sec.get(target)
        cursor=0
        for part in parts:
            for n in order:
                src,symbols,relocations,_,_=obj[n];segment=src.get(part)
                if not segment or segment["size"]==0:continue
                need(out and (n,part) in locations,"MachineSections","missing linked range")
                offset=locations[n,part]-out["address"]
                a=segment["alignment"];wanted=(cursor+a-1)&-a
                need(offset==wanted and (offset==cursor or target==".rodata" and not any(out["data"][cursor:offset])),
                     "MachineSections",n+" linked placement order and alignment")
                original=segment["data"];actual=out["data"][offset:offset+len(original)]
                need(len(actual)==len(original),"MachineSections","linked input section extent")
                last=0
                for (rn,pos),(code,symbol,add) in sorted(relocations.items()):
                    if rn!=part:continue
                    need(symbol in defs and pos>=last and actual[last:pos]==original[last:pos],"MachineLinkedBytes",n+":"+part)
                    disp=struct.unpack_from("<i",actual,pos)[0]
                    address=locations[n,part]+pos
                    need(original[pos:pos+4]==bytes(4) and address+disp-add==defs[symbol][1],
                         "MachineRelocation",f"{n}:{part}+{pos} target {symbol}")
                    if defs[symbol][4]==2:
                        need(pos>0 and original[pos-1]==0xe8,"MachineRelocation","function call opcode")
                    else:
                        need(code==2 and defs[symbol][4]==1,"MachineRelocation","data target")
                    last=pos+4;reloc_count+=1
                need(actual[last:]==original[last:],"MachineLinkedBytes",n+":"+part)
                cursor=offset+len(original);checked+=len(original)
        need(cursor==(out["size"] if out else 0),"MachineSections",target+" coverage")
    need(syms["aura_build_"+m["buildID"][7:]][1]==entry,"MachineEntry","origin symbol at entry")
    for n in order:
        need(sha(file_bytes(files,n))==m["objects"][n],"MachineObjectIdentity",n)
    need(sha(image)==m["artifactHash"],"MachineImageIdentity","actual ELF digest")
    return {"verifiedBytes":checked,"relocations":reloc_count,"symbols":len(defs),"objects":len(order),"entry":entry,
            "permissions":["RX .text","R .rodata","RW non-executable stack"]}


def check(stage,manifest,files,image):
    try:
        if stage=="assembly":
            _,fs,ds,count=assembly(manifest,files)
            return {"functions":len(fs),"staticObjects":len(ds),"instructions":count,"checkedABI":"fixed frame and callee saves"}
        if stage=="object":return objects(manifest,files)
        if stage=="elf":return linked(manifest,files,image)
        raise Issue("MachineStage",str(stage))
    except Issue:raise
    except (KeyError,IndexError,ValueError,TypeError,UnicodeError,struct.error) as exc:
        raise Issue("MachineStructure",f"{type(exc).__name__}: {exc}") from exc

