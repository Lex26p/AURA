"""Qualify the independent decoder and check nonexecuted copies of local W5 artifacts."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
from time import perf_counter
from unittest.mock import patch

from w6.common import Issue, ROOT, sha, wire
from w6.decoder import decode
from w6.image import read
from w6.machine import CATALOG, check, dual, operands_equal

# Fixed by hand from Intel SDM Vol. 2, not generated or assembled at test time.
# An @address is relative to the first byte of a vector in this table.
GOLDEN={
    "mov":("89 d8","eax,ebx"),"movzx":("0f b6 c3","eax,bl"),"lea":("48 8d 45 f8","rax,[rbp-8]"),
    "push":("55","rbp"),"pop":("5d","rbp"),"add":("01 d8","eax,ebx"),"sub":("29 d8","eax,ebx"),
    "imul":("0f af c3","eax,ebx"),"cmp":("39 d8","eax,ebx"),"test":("85 c0","eax,eax"),
    "xor":("31 c0","eax,eax"),"shl":("48 c1 e0 20","rax,32"),"shr":("48 c1 e8 20","rax,32"),
    "sete":("0f 94 c0","al"),"setne":("0f 95 c0","al"),"setb":("0f 92 c0","al"),
    "setbe":("0f 96 c0","al"),"seta":("0f 97 c0","al"),"setae":("0f 93 c0","al"),
    "je":("74 01","@3"),"jne":("75 02","@4"),"jb":("72 03","@5"),
    "ja":("77 04","@6"),"js":("78 05","@7"),"jmp":("eb 00","@2"),
    "call":("e8 01 00 00 00","@6"),"ret":("c3",""),"syscall":("0f 05",""),"rep movsb":("f3 a4","")
}
EXTRA=[
    ("mov","41 88 44 24 08","BYTE PTR [r12+8],al"),("mov","48 89 44 24 08","QWORD PTR [rsp+8],rax"),
    ("mov","66 44 8b 6d fe","r13w,WORD PTR [rbp-2]"),("mov","8b 85 00 ff ff ff","eax,DWORD PTR [rbp-256]"),
    ("mov","48 8b 05 f9 ff ff ff","rax,QWORD PTR [rip-7]"),("mov","48 b8 08 07 06 05 04 03 02 01","rax,72623859790382856"),
    ("mov","c6 45 ff 7f","BYTE PTR [rbp-1],127"),("mov","c7 45 fc 04 03 02 01","DWORD PTR [rbp-4],16909060"),
    ("mov","48 c7 c0 ff ff ff ff","rax,-1"),("mov","41 b1 fe","r9b,254"),("mov","45 89 f8","r8d,r15d"),
    ("movzx","40 0f b6 c7","eax,dil"),("movzx","0f b7 45 fe","eax,WORD PTR [rbp-2]"),
    ("movzx","48 0f b6 03","rax,BYTE PTR [rbx]"),("lea","4c 8d 15 00 00 00 00","r10,[rip]"),
    ("lea","4c 8d 54 24 10","r10,[rsp+16]"),("push","41 54","r12"),("pop","41 5f","r15"),
    ("add","48 83 c0 ff","rax,-1"),("add","04 ff","al,255"),("add","48 05 00 01 00 00","rax,256"),
    ("sub","2c 01","al,1"),("sub","48 83 ec 10","rsp,16"),("cmp","3d ff ff ff ff","eax,4294967295"),
    ("cmp","80 7d ff 00","BYTE PTR [rbp-1],0"),("cmp","48 81 f8 00 00 01 00","rax,65536"),
    ("cmp","44 3b 45 fc","r8d,DWORD PTR [rbp-4]"),("test","a8 01","al,1"),
    ("test","f7 c0 ff 00 00 00","eax,255"),("xor","34 7f","al,127"),
    ("imul","6b c3 fd","eax,ebx,-3"),("imul","48 69 c0 00 01 00 00","rax,rax,256"),
    ("shl","d1 e0","eax,1"),("shr","d3 e8","eax,cl"),("shl","c0 e0 02","al,2"),
    ("sete","41 0f 94 45 ff","BYTE PTR [r13-1]"),("jmp","e9 01 00 00 00","@6"),
    ("jne","0f 85 fa ff ff ff","@0"),("je","0f 84 04 00 00 00","@10"),
    ("jb","0f 82 04 00 00 00","@10"),("ja","0f 87 04 00 00 00","@10"),("js","0f 88 04 00 00 00","@10")]


def demand(condition,detail):
    if not condition:raise AssertionError(detail)


def reject(name,code,status,run):
    try:run()
    except Issue as e:
        demand((e.code,e.status)==(code,status),(name,e.code,e.status,e.detail))
        return {"name":name,"status":e.status,"diagnostic":e.code,"detail":str(e.detail)}
    raise AssertionError("unnoticed mutation: "+name)


def qualification():
    demand(set(GOLDEN)==set(CATALOG) and len(GOLDEN)==29,"coverage of MachineOpID")
    rows=[]
    for op,encoded,wanted in [*((k,*v) for k,v in GOLDEN.items()),*EXTRA]:
        raw=bytes.fromhex(encoded)
        observed=dual(raw)
        args=tuple(wanted.split(",")) if wanted else ()
        demand(len(observed)==1 and observed[0].end==len(raw) and observed[0].mnemonic==op and
               operands_equal(op,observed[0].operands,args),(encoded,wanted,observed))
        rows.append({"id":CATALOG[op],"bytes":raw.hex(),"mnemonic":op,"operands":list(args),"status":"Accepted"})
    rejected=[reject(label,"UnsupportedMachineEncoding","Unknown",lambda b=b:dual(bytes.fromhex(b)))
              for label,b in (("outside-profile NOP","90"),("truncated rel32","e8 01"),("reserved encoding","0f ff ff"),
                              ("SIB scaled index outside profile","48 8b 04 88"),("truncated repeated string","f3"),
                              ("unqualified mandatory prefix","f2 a4"),("high-byte register","88 e0"))]
    with patch("w6.machine.shutil.which",return_value=None):
        rejected.append(reject("external decoder unavailable","DecoderUnavailable","Unknown",lambda:dual(b"\xc3")))
    return {"machineOpIDs":len(GOLDEN),"golden":rows,"negative":rejected}


def load(path):
    raw=path.read_bytes();m=json.loads(raw)
    exe=Path(str(path).removesuffix(".manifest.json"))
    folder=Path(str(exe)+".build")
    files={n:(folder/n).read_bytes() for n in m["intermediates"] if (folder/n).exists()}
    return m,files,exe.read_bytes()


def signed_file(m,files,name,raw):
    f=dict(files);f[name]=raw
    manifest=deepcopy(m);digest=sha(raw)
    manifest["intermediates"][name]=digest
    if name in manifest["objects"]:manifest["objects"][name]=digest
    if name=="module.s":manifest["assemblyHash"]=digest
    return manifest,f


def mutations():
    product=ROOT/"w5/artifacts/programs/K-memory/K-memory.manifest.json"
    m,files,image=load(product)
    rows=[]
    whole=files["module.o"];secs,syms,rels,_,_=read(whole,1)
    def object_change(label,code,mutate):
        b=bytearray(whole);mutate(b)
        mm,ff=signed_file(m,files,"module.o",bytes(b))
        row=reject(label,code,"Rejected",lambda:check("object",mm,ff,image))
        row.update(stage="object",originalHash=sha(whole),submittedHash=sha(bytes(b)))
        rows.append(row)
    def replace(offset,value):
        def change(b):b[offset]=value
        return change
    def uint(fmt,pos,value):return lambda b:struct.pack_into(fmt,b,pos,value)
    text=secs[".text"]["offset"]
    demand(whole[text]==0x55,"known prologue starts with PUSH RBP")
    object_change("ET_REL register byte","MachineOperand",replace(text,0x53))
    sym=next(n for n in syms if n.startswith(".L"))
    pos=secs[".strtab"]["offset"]+secs[".strtab"]["data"].index(sym.encode()+b"\0")
    object_change("ET_REL local label identity","MachineSymbol",replace(pos,ord("X")))
    rt=secs[".rela.text"]["offset"]
    offset,orig_info,addend=struct.unpack_from("<QQq",whole,rt)
    object_change("ET_REL relocation offset","MachineRelocation",uint("<Q",rt,offset+1))
    object_change("ET_REL relocation rule","MachineRelocation",uint("<q",rt+16,-3))
    target=next(i for i,st in enumerate(struct.iter_unpack("<IBBHQQ",secs[".symtab"]["data"])) if st[1]==0x12)
    object_change("ET_REL symbolic reference","MachineRelocation",uint("<Q",rt+8,(target<<32)|(orig_info&0xffffffff)))
    sections,_,_,_,_=read(image,2)
    ph=struct.unpack_from("<Q",image,32)[0]
    for label,expected,fn in (
        ("linked text byte","MachineLinkedBytes",replace(sections[".text"]["offset"],0x30)),
        ("linked constant byte","MachineLinkedBytes",replace(sections[".rodata"]["offset"],0xab)),
        ("entry identity","MachineEntry",uint("<Q",24,0x400002)),
        ("segment kind","MachinePermissions",uint("<I",ph,0)),
        ("segment access","MachinePermissions",uint("<I",ph+4,7)),
        ("segment offset","MachineSegments",uint("<Q",ph+8,0))):
        altered=bytearray(image);fn(altered)
        mm={**m,"artifactHash":sha(altered)}
        row=reject(label,expected,"Rejected",lambda:check("elf",mm,files,bytes(altered)))
        row.update(stage="elf",originalHash=sha(image),submittedHash=sha(altered))
        rows.append(row)
    original=files["module.s"];alt=original.replace(b"    push rbp\n",b"    push rbx\n",1)
    mm,ff=signed_file(m,files,"module.s",alt)
    row=reject("assembly register","AssemblyInstruction","Rejected",lambda:check("assembly",mm,ff,image))
    row.update(stage="assembly",originalHash=sha(original),submittedHash=sha(alt));rows.append(row)
    return rows


def main():
    before=perf_counter()
    vectors=qualification()
    corpus=[]
    for pattern in ("w5/artifacts/programs/*/*.manifest.json","w5/artifacts/programs/*/reversed/*.manifest.json",
                    "w5/artifacts/numeric/*/*.manifest.json","w5/artifacts/relay-hosted/*.manifest.json",
                    "w6/artifacts/generated/*/*.manifest.json"):
        for path in sorted(ROOT.glob(pattern)):
            m,files,image=load(path);reports={}
            for stage in ("assembly","object","elf"):
                result=check(stage,m,files,image)
                reports[stage]=result["whole"] if stage=="object" else result
            corpus.append({"manifest":path.relative_to(ROOT).as_posix(),"buildID":m["buildID"],"revision":m["revision"],
                           "artifactHash":sha(image),"checks":reports,"status":"Accepted"})
    negative=mutations()
    executable=Path(shutil.which("objdump"))
    provenance={"program":str(executable),"realpath":str(executable.resolve()),"sha256":sha(executable.read_bytes()),
                "version":subprocess.check_output([executable,"--version"],text=True).splitlines()[0],
                "implementation":"GNU binutils/libopcodes; separate process under GPLv3+, without linking its library."}
    outcome={"status":"Accepted","environment":platform.platform(),"decoder":provenance,"qualification":vectors,
             "reference":"Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 2 (instruction encodings)",
             "referenceURL":"https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html",
             "choice":"W6 strictly decodes saved bytes with a project-local scalar decoder and GNU objdump. Full W4/W5 regeneration continues to require the frozen LLVM decoder; replacing it there requires a separate baseline and repeat acceptance.",
             "corpus":corpus,"mutations":negative,"elapsedSeconds":round(perf_counter()-before,3)}
    path=ROOT/"w6/results/machine.json";path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(outcome,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"status":"Accepted","opIDs":vectors["machineOpIDs"],"vectors":len(vectors["golden"]),
                      "negativeDecoder":len(vectors["negative"]),"mutations":len(negative),"packages":len(corpus)}))


if __name__=="__main__":main()

