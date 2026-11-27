"""Read recorded Core0 ELF artifacts by offsets; no dependency on the W5 parser."""
import struct
from .common import Issue


def need(ok,code,detail):
    if not ok:
        raise Issue(code,detail)


def read(raw,kind):
    if len(raw)>64<<20: raise Issue("ResourceLimit","ELF exceeds 64 MiB",status="Unknown")
    need(len(raw)>=64 and raw[:16]==bytes.fromhex("7f454c46020101000000000000000000"),"MachineELFHeader","ELF64 little-endian System V")
    typ,mach,version,entry,phoff,shoff,flags,ehsize,phwidth,phnum,shwidth,shnum,names=struct.unpack_from("<HHIQQQIHHHHHH",raw,16)
    need((typ,mach,version,flags,ehsize,shwidth)==(kind,62,1,0,64,64),"MachineELFHeader","profile header")
    need(1<shnum<=64 and 0<names<shnum and shoff%8==0 and shoff+64*shnum==len(raw),
         "MachineSections","section table bounds")
    headers=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+64*i) for i in range(shnum)]
    need(not any(headers[0]),"MachineSections","section zero")
    def blob(offset,size):
        need(offset+size<=len(raw),"MachineSections","file extent")
        return raw[offset:offset+size]
    def name_at(tab,off):
        end=tab.find(b"\0",off,min(off+2049,len(tab)))
        need(0<=off<len(tab) and end>=off,"MachineSymbol","bounded ELF string")
        try:return tab[off:end].decode("ascii")
        except UnicodeError:raise Issue("MachineSymbol","non-ASCII ELF identifier")
    table=blob(headers[names][4],headers[names][5])
    labels=[""]+[name_at(table,h[0]) for h in headers[1:]]
    need(len(labels)==len(set(labels)) and labels[names]==".shstrtab","MachineSections","unique section identities")
    sections={}
    attrs={".text":(1,6),".rodata":(1,2),".symtab":(2,0),".shstrtab":(3,0),".strtab":(3,0)}
    if kind==1:
        attrs.update({".text.start":(1,6),".data":(1,3),".bss":(8,3),".note.GNU-stack":(1,0),
                      ".rela.text":(4,64),".rela.text.start":(4,64)})
    spans=[(0,64),(shoff,len(raw))]
    for i,s in enumerate(headers[1:],1):
        n=labels[i];_,t,fl,addr,off,size,link,info,align,ent=s
        need(attrs.get(n)==(t,fl) and 0<align<=4096 and align&(align-1)==0 and off%align==0 and addr%align==0,
             "MachineSections",n)
        need(kind==2 and fl&2 or addr==0,"MachineSections","incorrect section address")
        need(t in (2,4) or (link,info,ent)==(0,0,0),"MachineSections","unexpected link metadata")
        if n in (".data",".bss",".note.GNU-stack"): need(not size,"MachineSections","unexpected mutable storage")
        content=blob(off,size if t!=8 else 0)
        if content:spans.append((off,off+len(content)))
        sections[n]={"data":content,"address":addr,"offset":off,"alignment":align,"size":size,
                     "index":i,"entrySize":ent,"link":link,"info":info}
    need({".text",".symtab",".strtab",".shstrtab"}<=sections.keys(),"MachineSections","required sections")
    if kind==1:
        need(".note.GNU-stack" in sections and (entry,phoff,phnum,phwidth)==(0,0,0,0),"MachineELFHeader","ET_REL headers")
    else:
        need((phoff,phnum,phwidth)==(64,3,56),"MachineSegments","three ELF program headers")
        spans.append((64,64+3*56))
        for i,(seg,rights) in enumerate(((1,5),(1,4),(0x6474e551,6))):
            typ,fl,off,va,pa,fs,ms,a=struct.unpack_from("<IIQQQQQQ",raw,phoff+i*phwidth)
            need(typ==seg and fl==rights,"MachinePermissions","RX code, R constants and RW GNU stack only")
            if i==2:
                need(off==va==pa==fs==ms==0 and a in (8,16),"MachineSegments","non-executable empty stack description")
            elif i==1 and ".rodata" not in sections:
                need((off,va,pa,fs,ms,a)==(232,0,0,0,0,4096),"MachineSegments","empty constants segment")
            else:
                sec=sections[(".text",".rodata")[i]]
                wanted=0x400000 if i==0 else (0x400fff+sections[".text"]["size"])&~4095
                need((off,va,pa,fs,ms)==(sec["offset"],wanted,sec["address"],sec["size"],sec["size"]) and va==pa
                     and a==4096 and off%a==0 and sec["size"]>0,"MachineSegments","exact loadable section and page layout")
    spans.sort()
    need(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"MachineSections","overlapping ELF ranges")
    symtab=sections[".symtab"]
    nsyms,rem=divmod(symtab["size"],24)
    if nsyms>200000:raise Issue("ResourceLimit","symbol count",status="Unknown")
    need(symtab["entrySize"]==24 and not rem and 0<symtab["info"]<=nsyms and
         symtab["link"]==sections[".strtab"]["index"],"MachineSymbol","symbol table links")
    strings=sections[".strtab"]["data"]
    syms={}; by_number=[]; file_symbols=[]
    for i,(no,info,vis,index,value,size) in enumerate(struct.iter_unpack("<IBBHQQ",symtab["data"])):
        name=name_at(strings,no); bind,t=info>>4,info&15
        need(bind in (0,1) and (i<symtab["info"])==(bind==0) and vis in (0,2),"MachineSymbol","binding/visibility")
        if not i:
            need(not any((no,info,vis,index,value,size)),"MachineSymbol","null symbol")
        elif index==0xfff1:
            need(t==4 and not bind and not size and not value,"MachineSymbol","only FILE may be absolute")
            file_symbols.append(name)
        elif index==0:
            need(kind==1 and bind==1 and name and not value and not size,"MachineSymbol","undefined executable symbol")
        else:
            need(index<len(labels) and labels[index] in (".text",".rodata",".text.start"),"MachineSymbol","invalid section index")
            sec=sections[labels[index]]
            need(sec["address"]<=value and value+size<=sec["address"]+sec["size"] and t in (0,1,2,3),
                 "MachineSymbol","symbol outside section: "+name)
            need((t==3 and not name and not bind) or (t!=3 and bool(name)),"MachineSymbol","named symbol")
        by_number.append(name)
        if i and name and index!=0xfff1:
            need(name not in syms,"MachineSymbol","duplicated symbol "+name)
            syms[name]=(labels[index] if index else "UND",value,size,bind,t,vis)
    rels={}
    for n,s in sections.items():
        if not n.startswith(".rela"):continue
        target=n[5:]
        need(target in sections and s["link"]==symtab["index"] and s["info"]==sections[target]["index"]
             and s["entrySize"]==24 and s["size"]%24==0,"MachineRelocation","RELA linked section")
        for pos,inf,add in struct.iter_unpack("<QQq",s["data"]):
            idx=inf>>32; code=inf&0xffffffff
            need(0<idx<len(by_number) and by_number[idx] in syms and code in (2,4) and add==-4 and
                 pos+4<=sections[target]["size"] and (target,pos) not in rels,"MachineRelocation","invalid Rela entry")
            rels[target,pos]=(code,by_number[idx],add)
    if kind==2:
        start=syms.get("_start")
        need(start and start[:2]==(".text",entry) and entry==0x400000 and start[3:]==(1,2,0),
             "MachineEntry","_start at ET_EXEC entry")
    return sections,syms,rels,entry,file_symbols
