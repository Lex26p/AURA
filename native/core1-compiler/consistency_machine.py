"""Read actual GNU as, object and loader boundaries for the structured x86-64 path."""
from hashlib import sha256
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from frontend import Diagnostic
from w5 import elf


def require(ok, code, where, detail):
    if not ok:
        raise Diagnostic(code, {"operation": where, "detail": detail}, "native-consistency", "semantic")


def tool(args):
    return subprocess.run(args, check=True, capture_output=True, timeout=90,
                          env={**os.environ, "LC_ALL":"C"}).stdout.decode("ascii")


def read_machine(work):
    """Join assembler line offsets to boundaries decoded independently by objdump."""
    source = work / "structured.s"
    app = work / "structured.o"
    raw = app.read_bytes()
    source_lines = source.read_text("ascii").splitlines()
    # GAS may truncate the displayed source to 199 bytes even with a larger
    # --listing-rhs-width. Bind the complete line and its occurrence before
    # assembly with a fixed-width comment. The tagged assembly must reproduce
    # the complete original ELF object, including symbols and relocations.
    tags = ["/*"+sha256(f"{number}\0{text}".encode("ascii")).hexdigest()+"*/"
            for number,text in enumerate(source_lines,1)]
    with tempfile.TemporaryDirectory(prefix="aura-r16-as-") as temp:
        listing, rebuilt = (Path(temp)/name for name in ("listing","unit.o"))
        tagged = Path(temp)/source.name
        tagged.write_bytes("".join(f"{tag} {text}\n" for tag,text in zip(tags,source_lines,strict=True)).encode("ascii"))
        tool(["as","--64","--listing-lhs-width=4","--listing-rhs-width=80",
              "-aln="+str(listing),tagged,"-o",rebuilt])
        require(rebuilt.read_bytes()==raw,"StageObjectMismatch",app.name,"reassembled bytes")
        lines = listing.read_text("ascii").splitlines()
    obj = elf.File(raw,1)
    # File validated every section extent in these immutable object bytes.
    view = memoryview(raw)
    sections = {s.name:view[s.offset:s.offset+s.size] for s in obj.sections.values() if s.flags & 4}
    instructions = {}
    section = None
    for line in tool(["objdump","-dw","--insn-width=16",app]).splitlines():
        match = re.fullmatch(r"Disassembly of section (.+):",line)
        if match:
            section = match[1]
        parts = line.split("\t")
        if len(parts)>=3 and parts[0].strip().endswith(":"):
            off = int(parts[0].strip()[:-1],16)
            instructions[section,off] = (bytes.fromhex(parts[1]),parts[2].strip())

    section = None
    counters, labels, by_line = {}, {}, {}
    last_line = 0
    for line in lines:
        prefix, tab, display = line.partition("\t")
        fields = prefix.split()
        if not tab or not fields or not fields[0].isdigit():
            continue
        line_no = int(fields[0])
        require(line_no==last_line+1 and line_no<=len(tags),"StageObjectMismatch",line_no,"listing occurrence")
        require(display.split(" ",1)[0]==tags[line_no-1],"StageObjectMismatch",line_no,"listing source identity")
        last_line=line_no
        text=source_lines[line_no-1]
        if text==".text":
            section = ".text"
        elif text.startswith(".section "):
            section = text.split()[1].split(",")[0]
        if text.endswith(":"):
            labels[text[:-1]] = (section,counters.get(section,0))
        if len(fields)<3:
            continue
        off = int(fields[1],16)
        code = bytes.fromhex("".join(fields[2:]))
        decoded = instructions.get((section,off))
        block = sections.get(section)
        require(decoded is not None and code==decoded[0] and block is not None and
                0<=off<=len(block)-len(code) and block[off:off+len(code)]==code,
                "StageObjectMismatch",line_no,"listing / disassembly boundary")
        require(off==counters.get(section,0),"StageObjectMismatch",line_no,"discontinuous application code")
        by_line[line_no]=(section,off,code,decoded[1],text)
        counters[section]=off+len(code)
    require(last_line==len(source_lines),"StageObjectMismatch",app.name,"unmapped source lines")
    require(len(by_line)==len(instructions),"StageObjectMismatch",app.name,"unmapped instructions")
    return obj, labels, by_line


def branch_target(code, off):
    if code[0]==0xeb or 0x70 <= code[0] <= 0x7f:
        return off+len(code)+int.from_bytes(code[1:],"little",signed=True)
    if code[0]==0xe9 or code[:1]==b"\x0f" and len(code)==6 and 0x80<=code[1]<=0x8f:
        return off+len(code)+int.from_bytes(code[-4:],"little",signed=True)
    return None


def linked_symbols(image,obj):
    """Apply each application relocation and compare the bytes actually mapped RX."""
    raw = image.read_bytes()
    _,kind,machine,_,_,phoff,_,_,_,phsize,nseg,*_ = elf.HEADER.unpack_from(raw)
    require((kind,machine,phsize)==(2,62,elf.PH.size),"StageObjectMismatch",image.name,"target")
    loads=[]
    for i in range(nseg):
        typ,flags,pos,va,_,size,*_ = elf.PH.unpack_from(raw,phoff+i*phsize)
        if typ==1 and flags&1:
            loads.append((va,size,pos))
    symbols={}
    for line in tool(["nm","-n","--defined-only",image]).splitlines():
        addr,_,name=line.split(None,2)
        symbols[name]=int(addr,16)
    groups={}
    for site in obj.relocs:
        groups.setdefault(site["section"],[]).append(site)
    for section in (".text",".text.start"):
        if section not in obj.sections or not obj.sections[section].size:
            continue
        block=bytearray(obj.data(section))
        members=[s for s in obj.by_name.values() if s.section==section]
        require(all(s.name in symbols for s in members),"StageSymbolMismatch",section,"definition absent")
        origins={symbols[s.name]-s.address for s in members}
        require(len(origins)==1,"StageSymbolMismatch",section,"inconsistent symbol addresses")
        base,=origins
        for site in groups.get(section,[]):
            name,off=site["symbol"],site["offset"]
            require(name in symbols,"StageSymbolMismatch",name,"undefined destination")
            require(site["kind"] in ("R_X86_64_PLT32","R_X86_64_PC32") and 0<=off<=len(block)-4
                    and block[off:off+4]==bytes(4),"StageRelocationMismatch",name,"relocation encoding")
            delta=symbols[name]+site["addend"]-(base+off)
            block[off:off+4]=struct.pack("<i",delta)
        containing=[pos+base-va for va,size,pos in loads if va<=base and base+len(block)<=va+size]
        require(len(containing)==1,"StageObjectMismatch",section,"RX extent")
        begin,=containing
        require(raw[begin:begin+len(block)]==block,"StageObjectMismatch",section,"linked machine bytes")
    return symbols
