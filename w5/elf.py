"""Independent byte-level verifier for AURA's static ELF64 and its GNU ET_REL inputs.

The accepted subset is deliberately smaller than general-purpose ELF. The loader
view follows https://gabi.xinuos.com/elf/07-pheader.html and relocation tables
follow https://gabi.xinuos.com/elf/06-reloc.html. No binutils output is parsed.
"""
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct, pack, unpack_from

HEADER = Struct("<16sHHIQQQIHHHHHH")
PH = Struct("<IIQQQQQQ")
SH = Struct("<IIQQQQIIQQ")
SYM = Struct("<IBBHQQ")
RELA = Struct("<QQq")
PAGE = 4096
BASE = 0x400000
GNU_STACK = 0x6474E551
MAX_BYTES = 64 << 20
MAX_SYMBOLS = 200_000
MAX_RELOCS = 200_000

# GNU as, -L --64, input supplied by W4 and the W5 bootstrap.
SECTIONS = {
    ".text":(1,6), ".text.start":(1,6), ".rodata":(1,2), ".data":(1,3),
    ".bss":(8,3), ".note.GNU-stack":(1,0), ".symtab":(2,0), ".strtab":(3,0),
    ".shstrtab":(3,0), ".rela.text":(4,64), ".rela.text.start":(4,64),
}
EXEC_SECTIONS = {".text",".rodata",".symtab",".strtab",".shstrtab"}
BOOT = bytes.fromhex("31 ed 48 83 e4 f0 fc e8 00 00 00 00 0f b6 f8 b8 3c 00 00 00 0f 05")


class ElfFault(ValueError):
    def __init__(self, code, detail):
        super().__init__(code, detail)
        self.code = code
        self.detail = detail


def require(valid, code, detail):
    if not valid:
        raise ElfFault(code, detail)


def align(value, amount):
    return (value+amount-1) & -amount


def interval(offset, size, length, code, detail):
    require(offset <= length and size <= length-offset, code, detail)


def no_overlap(spans, code):
    occupied = sorted((a,b,n) for a,b,n in spans if a < b)
    for (_,end,name),(start,_,other) in zip(occupied,occupied[1:]):
        require(end <= start,code,f"{name} overlaps {other}")


@dataclass(frozen=True)
class Section:
    index: int
    name: str
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int

    def info_dict(self):
        return {"address":self.address,"offset":self.offset,"size":self.size,"alignment":self.align,
                "type":self.kind,"flags":self.flags,"index":self.index}


@dataclass(frozen=True)
class Symbol:
    name: str
    section: str
    address: int
    size: int
    binding: int
    kind: int
    visibility: int

    def info_dict(self):
        return {"section":self.section,"address":self.address,"size":self.size,
                "binding":("LOCAL","GLOBAL")[self.binding],
                "type":("NOTYPE","OBJECT","FUNC","SECTION","FILE")[self.kind],"visibility":self.visibility}


def string_at(table, offset, code):
    require(offset < len(table),code,"string offset exceeds table")
    end = table.find(b"\0",offset,min(len(table),offset+2049))
    require(end >= 0,code,"unterminated or overlong ELF name")
    try:
        return table[offset:end].decode("ascii")
    except UnicodeError as exc:
        raise ElfFault(code,"non-ASCII symbol or section") from exc


class File:
    def __init__(self, raw, file_type):
        require(isinstance(raw,bytes),"ELFInput","expected immutable ELF bytes")
        require(len(raw)<=MAX_BYTES,"ResourceLimit","ELF input exceeds 64 MiB")
        require(raw[:4]==b"\x7fELF","ELFMagic","ELF signature")
        require(raw[4:5]==b"\x02","ELFClass","ELFCLASS64 required")
        require(raw[5:6]==b"\x01","ELFEndian","little-endian encoding required")
        require(len(raw)>=HEADER.size,"ELFHeader","truncated ELF64 header")
        ident,kind,machine,ver,self.entry,po,so,flags,hs,pe,pn,se,sn,si=HEADER.unpack_from(raw)
        require(machine==62,"ELFMachine","EM_X86_64 required")
        require(kind==file_type,"ELFType","wrong object type")
        require(ident[6:]==b"\1"+bytes(9) and ver==1 and not flags and hs==HEADER.size,
                "ELFHeader","ELF64 System V header/version")
        require(se==SH.size and 1<sn<=64 and 0<si<sn and so%8==0,
                "ELFSectionTable","invalid section header table")
        interval(so,sn*se,len(raw),"ELFSectionTable","section table outside file")
        require(so+sn*se==len(raw),"ELFSectionTable","unexpected data following section table")
        self.raw=raw
        self.kind=kind
        spans=[(0,hs,"ELF header"),(so,so+sn*se,"section table")]
        if kind==2:
            require(po==hs and pe==PH.size and pn==3,"ELFProgramHeaders","three ELF64 program headers")
            interval(po,pe*pn,len(raw),"ELFProgramHeaders","program table outside file")
            spans.append((po,po+pe*pn,"program table"))
        else:
            require((self.entry,po,pn,pe)==(0,0,0,0),"ELFHeader","ET_REL has no entry or program headers")
        raw_sections=[SH.unpack_from(raw,so+i*se) for i in range(sn)]
        require(not any(raw_sections[0]),"ELFSectionTable","reserved section zero must be empty")
        names=raw_sections[si]
        require(names[1]==3 and names[5]>0,"ELFSectionTable","invalid section name table")
        interval(names[4],names[5],len(raw),"ELFSectionTable","section names outside file")
        nametab=raw[names[4]:names[4]+names[5]]
        self.sections={}
        self.number={0:"UND"}
        for i,h in enumerate(raw_sections[1:],1):
            name=string_at(nametab,h[0],"ELFSectionTable")
            s=Section(i,name,*h[1:])
            require(name in SECTIONS and (kind==1 or name in EXEC_SECTIONS),"ELFSectionTable","outside profile: "+name)
            require(name not in self.sections and (s.kind,s.flags)==SECTIONS[name],
                    "ELFSectionTable","name, flags or type: "+name)
            require(0<s.align<=PAGE and not (s.align & (s.align-1)) and s.offset%s.align==0,
                    "ELFSectionTable","invalid alignment: "+name)
            require(s.address%s.align==0 and s.address+s.size<1<<63,
                    "ELFSectionTable","invalid section address: "+name)
            if kind==1 or not (s.flags & 2):
                require(s.address==0,"ELFSectionTable","unexpected section address: "+name)
            if name in (".data",".bss",".note.GNU-stack"):
                require(s.size==0,"ELFSectionTable","unregistered writable or stack-note content")
            if s.kind not in (2,4):
                require((s.link,s.info,s.entsize)==(0,0,0),"ELFSectionTable","unexpected section links: "+name)
            interval(s.offset,0 if s.kind==8 else s.size,len(raw),"ELFSectionTable","section outside file: "+name)
            if s.kind!=8:
                spans.append((s.offset,s.offset+s.size,name))
            self.sections[name]=s
            self.number[i]=name
        no_overlap(spans,"ELFSectionTable")
        needed={".text",".symtab",".strtab",".shstrtab"}
        if kind==1:
            needed.add(".note.GNU-stack")
        require(needed <= self.sections.keys() and self.number[si]==".shstrtab",
                "ELFSectionTable","required sections and section-name table")
        for n in (".strtab",".shstrtab"):
            table=self.data(n)
            require(table[:1]==b"\0" and table[-1:]==b"\0","ELFSectionTable","invalid string table "+n)
        self.symbols,self.by_name=self.read_symbols()
        self.relocs=self.read_relocations()
        self.segments=self.programs(po,pe,pn) if kind==2 else []

    def data(self,name):
        s=self.sections[name]
        return self.raw[s.offset:s.offset+s.size]

    def read_symbols(self):
        tab=self.sections[".symtab"]
        require(tab.link==self.sections[".strtab"].index and tab.entsize==SYM.size
                and tab.size%SYM.size==0 and 0<tab.info<=tab.size//SYM.size,
                "ELFSymbolTable","invalid symbol table metadata")
        count=tab.size//SYM.size
        require(count<=MAX_SYMBOLS,"ResourceLimit","too many ELF symbols")
        rows=[]
        by_name={}
        strings=self.data(".strtab")
        for i in range(count):
            st=SYM.unpack_from(self.raw,tab.offset+i*SYM.size)
            off,info,other,sec,value,size=st
            if not i:
                require(not any(st),"ELFSymbolTable","invalid null symbol")
                rows.append(Symbol("","UND",0,0,0,0,0))
                continue
            bind,typ=info>>4,info&15
            name=string_at(strings,off,"ELFSymbolTable")
            require(bind in (0,1) and (i<tab.info)==(bind==0) and typ in (0,1,2,3,4)
                    and other in (0,2),"ELFSymbolTable","unsupported symbol: "+name)
            if sec==0xfff1:
                require(bind==0 and typ==4 and other==value==size==0 and name,
                        "ELFSymbolTable","only input-file symbols may be absolute")
                section="ABS"
            elif sec==0:
                require(self.kind==1 and name and bind==1 and value==size==0 and typ in (0,1,2),
                        "ELFSymbolTable","undefined symbol: "+name)
                section="UND"
            else:
                require(sec in self.number,"ELFSymbolTable","invalid symbol section for "+name)
                section=self.number[sec]
                target=self.sections[section]
                require(section in (".text",".text.start",".rodata") and target.address<=value
                        and value+size<=target.address+target.size,
                        "ELFSymbolTable","symbol outside its section: "+name)
                require((typ==3 and bind==0 and not name) or (typ in (0,1,2) and bool(name)),
                        "ELFSymbolTable","expected named symbol or section reference")
                if typ==2:
                    require(section.startswith(".text") and size>0,"ELFSymbolTable","function extent: "+name)
                if typ==1:
                    require(section==".rodata","ELFSymbolTable","object outside constants: "+name)
            sym=Symbol(name,section,value,size,bind,typ,other)
            if name and section!="ABS":
                require(name not in by_name,"ELFSymbolTable","duplicate symbol "+name)
                by_name[name]=sym
            rows.append(sym)
        return rows,by_name

    def read_relocations(self):
        rels=[]
        for name,tab in self.sections.items():
            if tab.kind!=4:
                continue
            source=name[len(".rela"):]
            require(source in self.sections and self.number.get(tab.info)==source
                    and self.number.get(tab.link)==".symtab" and tab.entsize==RELA.size and tab.size%RELA.size==0,
                    "ELFRelocation","invalid relocation table "+name)
            require(len(rels)+tab.size//RELA.size<=MAX_RELOCS,"ResourceLimit","too many ELF relocations")
            used=[]
            for at in range(tab.offset,tab.offset+tab.size,RELA.size):
                pos,info,addend=RELA.unpack_from(self.raw,at)
                typ=info & 0xffffffff
                sym=info>>32
                require(typ in (2,4) and addend==-4 and 0<sym<len(self.symbols)
                        and pos+4<=self.sections[source].size,
                        "ELFRelocation","unsupported relocation kind, address, addend or symbol")
                symbol=self.symbols[sym]
                require(symbol.name and symbol.binding==1 and symbol.section!="ABS",
                        "ELFRelocation","registered operation uses a named nonlocal target")
                used.append((pos,pos+4,symbol.name))
                rels.append({"section":source,"offset":pos,"kind":{2:"R_X86_64_PC32",4:"R_X86_64_PLT32"}[typ],
                             "symbol":symbol.name,"addend":addend})
            no_overlap(used,"ELFRelocation")
        return rels

    def programs(self,offset,width,count):
        out=[]
        text=self.sections[".text"]
        require(text.size>0 and text.address==BASE,"ELFSegment","text must start at the static image base")
        ro=self.sections.get(".rodata")
        for i in range(count):
            typ,flags,pos,va,pa,fs,ms,alignment=PH.unpack_from(self.raw,offset+i*width)
            if i==2:
                require(typ==GNU_STACK,"ELFProgramHeaders","missing explicit GNU_STACK")
                require(flags==6,"ELFPermissions","stack must be read/write and non-executable")
                require((pos,va,pa,fs,ms)==(0,0,0,0,0) and alignment in (8,16),
                        "ELFSegment","unexpected stack image")
            else:
                require(typ==1,"ELFSegment","expected a static PT_LOAD")
                require(flags==(5,4)[i],"ELFPermissions","code RX and constants R")
                require(fs==ms and fs<=len(self.raw) and pos<=len(self.raw)-fs,
                        "ELFSegmentSize","file and memory extents")
                require(pa==va and alignment==PAGE,"ELFSegment","page alignment and physical/virtual address")
                section=text if i==0 else ro
                if section is None:
                    # GNU ld 2.46 emits this zero-length placeholder for an empty PHDR.
                    require(fs==ms==va==0 and pos==offset+width*count,
                            "ELFSegment","empty constants segment")
                else:
                    require(va%PAGE==pos%PAGE==0 and va==section.address and pos==section.offset,
                            "ELFSegment","PT_LOAD must map exactly its named section")
                    require(fs==section.size,"ELFSegmentSize","PT_LOAD and section lengths differ")
                    expected=BASE if i==0 else align(text.address+text.size,PAGE)
                    require(va==expected,"ELFSegment","virtual layout of .text and .rodata")
            out.append({"type":"PT_GNU_STACK" if i==2 else "PT_LOAD","flags":flags,"offset":pos,"address":va,
                        "fileSize":fs,"memorySize":ms,"alignment":alignment})
        start=self.by_name.get("_start")
        require(start is not None,"ELFMissingSymbol","_start")
        require(start.kind==2 and start.binding==1 and start.section==".text" and start.address==self.entry==BASE,
                "ELFEntry","e_entry must name the first byte of _start")
        return out


def file_summary(file):
    sections={name:sec.info_dict() for name,sec in file.sections.items()}
    symbols={name:s.info_dict() for name,s in file.by_name.items()}
    return {"type":"ET_EXEC" if file.kind==2 else "ET_REL","class":"ELF64","machine":"EM_X86_64",
            "endianness":"little","entry":file.entry,"sections":sections,"segments":file.segments,
            "symbols":symbols,"relocations":file.relocs,"textHash":sha256(file.data(".text")).hexdigest(),
            "rodataHash":sha256(file.data(".rodata") if ".rodata" in sections else b"").hexdigest()}


def inspect_image(raw):
    return file_summary(File(raw,2))


def inspect_object(raw):
    return file_summary(File(raw,1))



def verify_link(image, objects, entry_symbol):
    """Compare each linked byte and symbol to ordered, independently accepted objects.

    This function never emits an executable. The order of objects is the recorded
    argument order of GNU ld, and layout follows the pinned Core0 linker script.
    """
    exe=File(image,2)
    require(isinstance(objects,dict) and objects,"ELFLinkEvidence","ordered ET_REL inputs required")
    require(len(objects)<=4096 and sum(len(b) for b in objects.values())<=MAX_BYTES,
            "ResourceLimit","object closure exceeds profile limits")
    units={n:File(raw,1) for n,raw in objects.items()}
    imported={}
    exports={}
    for name,unit in units.items():
        for sym in unit.by_name.values():
            if sym.section=="UND":
                imported[sym.name]=name
            elif sym.binding==1:
                require(sym.name not in exports,"ELFDuplicateSymbol","multiple definitions of "+sym.name)
                exports[sym.name]=(name,sym)
    missing=sorted(set(imported)-set(exports))
    require(not missing,"ELFMissingSymbol","unresolved inputs: "+", ".join(missing))
    require(entry_symbol in exports and exports[entry_symbol][1].kind==2
            and exports[entry_symbol][1].section==".text","ELFMissingSymbol","missing source entry: "+str(entry_symbol))
    require("_start" in exports,"ELFMissingSymbol","no bootstrap definition")
    bootname,start=exports["_start"]
    boot=units[bootname]
    require(start.section==".text.start" and start.address==0 and start.size==len(BOOT)
            and boot.data(".text.start")==BOOT,"ELFBootstrap","closed Core0 startup instructions")
    boot_reloc=[r for r in boot.relocs if r["section"]==".text.start"]
    require(len(boot_reloc)==1 and boot_reloc[0]["offset"]==8 and boot_reloc[0]["symbol"]==entry_symbol,
            "ELFRelocation","bootstrap must directly call the pinned program entry")
    require(sum(".text.start" in f.sections for f in units.values())==1,
            "ELFBootstrap","exactly one startup section")

    bases={}
    maps={}
    for output, inputs in ((".text",(".text.start",".text")),(".rodata",(".rodata",))):
        section=exe.sections.get(output)
        current=section.address if section else 0
        for part in inputs:
            for name,obj in units.items():
                src=obj.sections.get(part)
                if src is None or not src.size:
                    continue
                require(section is not None,"ELFSectionTable","missing output "+output)
                expected=align(current,src.align)
                gap=expected-current
                if gap:
                    # W4 text has one-byte alignment. Permissible constants padding is zero.
                    require(output==".rodata","ELFSegment","unexpected executable padding")
                    begin=section.offset+current-section.address
                    require(not any(image[begin:begin+gap]),"ELFRodataMismatch","nonzero constants padding")
                bases[name,part]=expected
                maps[name,part]=(output,section.offset+expected-section.address)
                current=expected+src.size
        if section:
            require(current-section.address==section.size,"ELFSegmentSize","unaccounted bytes in "+output)
    require(start.address+bases[bootname,".text.start"]==exe.entry,"ELFEntry","boot object not mapped at entry")

    # Local symbol names generated by W4 include their qualified source function.
    # File symbols and section symbols are linker metadata, and are checked separately.
    expected_symbols={}
    for n,obj in units.items():
        for s in obj.by_name.values():
            if s.section=="UND":
                continue
            require((n,s.section) in bases,"ELFSymbolTable","symbol has no mapped section: "+s.name)
            output,_=maps[n,s.section]
            symbol=Symbol(s.name,output,bases[n,s.section]+s.address,s.size,s.binding,s.kind,s.visibility)
            require(s.name not in expected_symbols,"ELFDuplicateSymbol","duplicate linked name "+s.name)
            expected_symbols[s.name]=symbol
    for name,sym in expected_symbols.items():
        require(name in exe.by_name,"ELFMissingSymbol","missing from executable: "+name)
        require(exe.by_name[name]==sym,"ELFSymbolMismatch","binding, visibility, address, type or size: "+name)
    require(exe.by_name.keys()==expected_symbols.keys(),"ELFSymbolMismatch","unexpected linked symbol")
    for sym in exe.symbols:
        if sym.kind==4:
            require(sym.name in units,"ELFSymbolTable","unrecognized linker input file name: "+sym.name)

    rels=[]
    verified=0
    for (name,part),(output,offset) in maps.items():
        obj=units[name]
        block=obj.data(part)
        copied=0
        def ordinary(start,end):
            require(image[offset+start:offset+end]==block[start:end],
                    "ELFTextMismatch" if output==".text" else "ELFRodataMismatch",
                    f"{name}:{part} offsets {start}..{end} differ")
        applicable=sorted((r for r in obj.relocs if r["section"]==part),key=lambda r:r["offset"])
        for r in applicable:
            pos=r["offset"]
            target=expected_symbols[r["symbol"]]
            pc=bases[name,part]+pos
            delta=target.address+r["addend"]-pc
            require(-(1<<31)<=delta<1<<31 and block[pos:pos+4]==bytes(4),
                    "ELFRelocation","PC-relative relocation range or placeholder")
            if target.kind==2:
                require(pos>0 and block[pos-1]==0xe8,"ELFRelocation","function relocation outside direct call")
            else:
                require(target.kind==1 and target.section==".rodata" and r["kind"]=="R_X86_64_PC32",
                        "ELFRelocation","Core0 data relocation targets a named static")
            require(image[offset+pos:offset+pos+4]==pack("<i",delta),
                    "ELFRelocation",f"{name}:{part}+{pos} does not encode S+A-P for {target.name}")
            ordinary(copied,pos)
            copied=pos+4
            rels.append({"object":name,**r,"place":pc,"target":target.address,"displacement":delta})
        ordinary(copied,len(block))
        verified+=len(block)
    return {"status":"Accepted","entrySymbol":entry_symbol,"entryAddress":expected_symbols[entry_symbol].address,
            "elfEntry":exe.entry,"objects":{n:sha256(raw).hexdigest() for n,raw in objects.items()},
            "relocations":rels,"verifiedBytes":verified,"symbolsVerified":len(expected_symbols),
            "sections":[{"object":n,"section":s,"output":dest,"address":bases[n,s],"fileOffset":off,
                         "size":units[n].sections[s].size} for (n,s),(dest,off) in maps.items()]}



def _partition_witness(units):
    from bisect import bisect_right

    definitions={}
    local_positions={}
    relocations=[]
    imports=set()
    for name,obj in units.items():
        regions={".text":[],".rodata":[]}
        for symbol in obj.by_name.values():
            if symbol.section=="UND":
                imports.add(symbol.name)
            elif symbol.binding==1:
                domain=".text" if symbol.kind==2 else ".rodata"
                require(symbol.kind in (1,2) and symbol.section==domain and symbol.name not in definitions,
                        "ELFPartitionSymbol","invalid or duplicate W4 definition: "+symbol.name)
                regions[domain].append(symbol)
        require(".text.start" not in obj.sections,"ELFPartitionSymbol","bootstrap is outside the W4 module set")
        for domain,syms in regions.items():
            if domain not in obj.sections:
                continue
            data=obj.data(domain)
            syms.sort(key=lambda s:s.address)
            cursor=0
            padding=obj.sections[domain].align-1 if domain==".rodata" else 0
            for s in syms:
                # A declared zero-size static still has a single backing byte in W4.
                end=s.address+max(1,s.size)
                require(cursor<=s.address<=cursor+padding and not any(data[cursor:s.address]) and end<=len(data),
                        "ELFPartitionBytes",f"unaccounted bytes before {s.name} in {name}")
                definitions[s.name]=(domain,s.kind,s.visibility,s.size,data[s.address:end])
                cursor=end
            require(len(data)-cursor<=padding and not any(data[cursor:]),
                    "ELFPartitionBytes","unaccounted trailing bytes in "+name+":"+domain)
        funcs=regions[".text"]
        starts=[s.address for s in funcs]

        def resolve(relative,width):
            index=bisect_right(starts,relative)-1
            require(index>=0 and relative+width<=funcs[index].address+funcs[index].size,
                    "ELFPartitionSymbol","local label/relocation outside any function in "+name)
            owner=funcs[index]
            return owner.name,relative-owner.address

        for sym in obj.by_name.values():
            if sym.binding==0:
                require(sym.section==".text" and sym.kind==0 and sym.size==0 and sym.name not in local_positions,
                        "ELFPartitionSymbol","unexpected or duplicate code label: "+sym.name)
                local_positions[sym.name]=(*resolve(sym.address,1),sym.visibility)
        for r in obj.relocs:
            require(r["section"]==".text","ELFPartitionRelocation","relocation outside W4 .text")
            owner,pos=resolve(r["offset"],4)
            relocations.append((owner,pos,r["kind"],r["symbol"],r["addend"]))
    missing=imports-set(definitions)
    require(not missing,"ELFMissingSymbol","unresolved W4 module inputs: "+", ".join(sorted(missing)))
    return definitions,local_positions,sorted(relocations)


def verify_partition(whole, units):
    """Prove split modules retain W4 instructions, constants, labels and named targets."""
    require(isinstance(units,dict) and units,"ELFLinkEvidence","ordered W4 module objects required")
    require(len(units)<=4096 and isinstance(whole,bytes) and sum(len(b) for b in units.values())<=MAX_BYTES,
            "ResourceLimit","partition evidence exceeds profile limits")
    wanted,expected_labels,expected_relocs=_partition_witness({"module.o":File(whole,1)})
    got,labels,relocs=_partition_witness({n:File(b,1) for n,b in units.items()})
    require(got.keys()==wanted.keys(),"ELFPartitionSymbol","global definitions differ from the accepted W4 object")
    for n,w in wanted.items():
        require(w[:4]==got[n][:4],"ELFPartitionSymbol","type, section, visibility or size changed: "+n)
        require(w[4]==got[n][4],"ELFPartitionBytes","definition bytes changed: "+n)
    require(labels==expected_labels,"ELFPartitionSymbol","block labels differ in their function-relative positions")
    require(relocs==expected_relocs,"ELFPartitionRelocation","call/static relocations differ from accepted W4")
    return {"status":"Accepted","wholeObjectHash":sha256(whole).hexdigest(),"units":len(units),
            "definitions":len(wanted),"labels":len(labels),"relocations":len(relocs),
            "definitionBytes":sum(len(d[4]) for d in wanted.values())}

