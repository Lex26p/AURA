"""Translate archived R16 instruction extents onto the actual Linux RX load segments."""
from collections import defaultdict
import os
from pathlib import Path
import re
import struct
import subprocess

from allocation_package import canonical, digest
from r16_suite import load, sha


def symbols_and_relocations(path):
    table=subprocess.check_output(["readelf","-sWr",path],text=True,env={**os.environ,"LC_ALL":"C"})
    syms=defaultdict(list)
    sites=defaultdict(list)
    target=None
    for line in table.splitlines():
        head=re.match(r"Relocation section '([^']+)'",line)
        if head:
            target=head[1].removeprefix(".rela")
            continue
        fields=line.split()
        if len(fields)>=3 and fields[2] in ("R_X86_64_PC32","R_X86_64_PLT32"):
            assert target and len(fields)==7 and fields[5] in ("+","-"),line
            addend=int(fields[6],16)*(1 if fields[5]=="+" else -1)
            sites[target].append([int(fields[0],16),fields[2],fields[4],addend])
        elif len(fields)>=3 and fields[2].startswith("R_") and target and target.startswith(".text"):
            raise ValueError("unhandled text relocation "+line)
        elif len(fields)==8 and fields[0][:-1].isdecimal() and fields[0].endswith(":") and fields[6].isdecimal():
            syms[fields[7]].append([int(fields[1],16),int(fields[2]),int(fields[6]),fields[3]])
    return syms,sites


class Image:
    def __init__(self,path,kind):
        self.raw=path.read_bytes()
        header=struct.unpack_from("<16sHHIQQQIHHHHHH",self.raw)
        assert header[0][:7]==b"\x7fELF\x02\x01\x01" and header[1:3]==(kind,62)
        self.entry=header[4]
        self.segments=[struct.unpack_from("<II6Q",self.raw,header[5]+i*header[9]) for i in range(header[10])]
        self.sections=[struct.unpack_from("<IIQQQQIIQQ",self.raw,header[6]+i*header[11]) for i in range(header[12])]
        names=self.sections[header[13]]
        raw_names=self.raw[names[4]:names[4]+names[5]]
        self.names=[raw_names[s[0]:raw_names.index(b"\x00",s[0])].decode("ascii") for s in self.sections]
        self.symbols,self.sites=symbols_and_relocations(path)

    def symbol(self,name):
        values=self.symbols.get(name,[])
        assert len(values)==1,("ambiguous or absent symbol",name,values)
        return values[0]

    def function(self,name):
        pos,size,index,kind=self.symbol(name)
        s=self.sections[index]
        assert kind=="FUNC" and size>0 and s[2]&4 and pos+size<=s[5]
        raw=self.raw[s[4]+pos:s[4]+pos+size]
        relative=[[off-pos,k,sym,a] for off,k,sym,a in self.sites[self.names[index]] if pos<=off<pos+size]
        return raw,relative,self.names[index]

    def rx(self,va,size):
        ranges=[ph[2]+va-ph[3] for ph in self.segments if ph[0]==1 and ph[1]&1 and not ph[1]&2
                and ph[3]<=va and va+size<=ph[3]+ph[5]<=ph[3]+ph[6]]
        assert len(ranges)==1,("expected one file-backed RX mapping",va,size)
        return self.raw[ranges[0]:ranges[0]+size]


def bind(raw,relocations,virtual,elf):
    relocated=bytearray(raw)
    for off,kind,target,addend in relocations:
        assert kind in ("R_X86_64_PC32","R_X86_64_PLT32") and 0<=off<=len(raw)-4
        assert raw[off:off+4]==bytes(4)
        address=elf.symbol(target)[0]
        relocated[off:off+4]=struct.pack("<i",address+addend-(virtual+off))
    return bytes(relocated)


def compare(ir,variant,variant_name):
    plan,machine,lower=(load(ir/n) for n in ("semantic-plan.json","native-machine.json","lowering-map.json"))
    assert sha(ir/"structured.s")==lower["assembly"] and sha(ir/"structured.o")==machine["object"]
    before=Image(ir/"structured.o",1)
    after=Image(variant/"structured.o",1)
    image=Image(variant/"program",2)
    rows={}
    sources=(ir/"structured.s").read_bytes().splitlines()
    divided=(variant/"structured.s").read_bytes().splitlines()
    assert len(divided)==len(sources)
    permitted={}
    discarded=None
    for fn in plan["functions"]:
        key=fn["id"]
        section=".text.aura."+digest(canonical([fn["definition"],key])).split(":")[1]
        lowering=lower["functions"][key]
        first=lowering["lines"][0][0]-1
        permitted[first]=f'.section {section},"ax",@progbits'.encode()
        symbol=machine["functions"][key]["symbol"]
        original,relocs,_=before.function(symbol)
        actual,placed,part=after.function(symbol)
        if variant_name!="base":
            assert part==section,(key,part,section)
        assert (original,relocs)==(actual,placed),(key,"object function or relocations")
        oldoff=before.symbol(symbol)[0]
        serialized=machine["functions"][key]
        assert relocs==[[off-oldoff,k,target,a] for off,k,target,a,_ in serialized["relocations"]]
        spans=[[lo-oldoff,hi-oldoff,op] for lo,hi,op in serialized["spans"]]
        operations={r["id"] for r in fn["operations"]}
        assert set(lowering["visited"])==operations
        assert spans[0][0]==0 and spans[-1][1]==len(actual)
        assert all(0<=lo<hi<=len(actual) and (op is None or op in operations) for lo,hi,op in spans)
        assert all(a[1]==b[0] for a,b in zip(spans,spans[1:]))
        row={"definition":fn["definition"],"symbol":symbol,"objectSection":part,"objectBytes":len(actual),
             "operations":len(operations),"relocations":len(relocs),"ranges":len(spans),
             "rangeHash":digest(canonical(spans)),"objectBytesHash":digest(actual)}
        if symbol in image.symbols:
            addr,size,_,kind=image.symbol(symbol)
            assert size==len(actual) and kind=="FUNC",(key,size,len(actual))
            logical=bind(actual,placed,addr,image)
            assert image.rx(addr,size)==logical,(key,"RX bytes")
            row.update(virtualAddress=addr,linkedHash=digest(logical))
        else:
            assert variant_name=="gc",(key,"symbol lost without GC")
            if discarded is None:
                text=(variant/"link.map").read_text()
                discarded=set(text.split("Discarded input sections",1)[1].split("Memory Configuration",1)[0].split())
            assert part in discarded,(key,"missing discard in link map")
            row["discardedSection"]=part
        rows[key]=row
    assert set(machine["functions"])==set(lower["functions"])==rows.keys()
    for i,(old,new) in enumerate(zip(sources,divided,strict=True)):
        if i in permitted and variant_name!="base":
            assert old==b".text" and new==permitted[i]
        else:
            assert old==new
    # Check startup bytes in structured.o too. CRT-hosted applications have main,
    # freestanding applications put _start in their own .text.start segment.
    entry="main" if "main" in before.symbols else "_start"
    original,relocs,_=before.function(entry)
    actual,placed,part=after.function(entry)
    addr,size,*_=image.symbol(entry)
    assert size==len(actual) and (original,relocs)==(actual,placed)
    assert image.rx(addr,size)==bind(actual,placed,addr,image)
    assert image.entry==image.symbol("_start")[0]
    preserve={plan["entry"],*plan.get("workerFunctions",[])}
    for binding in plan.get("foreign",{}).get("bindings",{}).values():
        assert binding["symbol"] in image.symbols,binding
        if "function" in binding:
            preserve.add(binding["function"])
    assert all("virtualAddress" in rows[k] for k in preserve)
    return {"elf":sha(variant/"program"),"object":sha(variant/"structured.o"),"startup":entry,
            "startupBytes":size,"startupRelocations":len(relocs),"startupSection":part,"functions":rows}
