"""Qualify the native CJ1 image loader against GNU binutils and Linux mappings."""
import ctypes
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import resource
import select
import struct
import subprocess
import tempfile
import zlib

from allocation_contracts import ROOT, sha
from allocation_package import write_archive


IMAGE = ROOT / "build/core1/r14/elf64-loader"
EVIDENCE = ROOT / "evidence/core1/r14-elf.json"
WORD = struct.Struct("<Q")
EH = struct.Struct("<16sHHIQQQIHHHHHH")
SH = struct.Struct("<IIQQQQIIQQ")
PH = struct.Struct("<IIQQQQQQ")
SYM = struct.Struct("<IBBHQQ")
RELA = struct.Struct("<QQq")
STATES = ("Ok InvalidMagic UnsupportedClass UnsupportedMachine InvalidHeader InvalidSection "
          "InvalidSegment BoundsViolation AlignmentViolation DuplicateSymbol UndefinedSymbol "
          "UnsupportedRelocation RelocationOverflow MappingFailed PermissionDenied "
          "InvalidEntryPoint InvalidSymbol ResourceLimit").split()

OBJECT = """
.section .text
.globl entry
.type entry,@function
entry: ret
.size entry,.-entry
.section .rodata
.local stamp
stamp: .ascii "AURA"
.section .data
.globl datum
.hidden datum
datum:
 .quad datum+3
 .long 0
 .reloc .-4, R_X86_64_PC32, entry-4
 .long 0
 .reloc .-4, R_X86_64_PLT32, entry-4
 .long 0
 .reloc .-4, R_X86_64_32, stamp
 .long 0
 .reloc .-4, R_X86_64_32S, datum
.weak optional
 .quad optional
 .quad .rodata
.section .bss
.balign 16
.globl scratch
scratch: .skip 32
"""


def tool(*argv):
    run = subprocess.run(argv, capture_output=True, check=True, timeout=30)
    return run.stdout.decode()


class Tables:
    """Locate test mutations by the public ELF layout. GNU ld supplies patched bytes."""
    def __init__(self, data):
        self.header = EH.unpack_from(data)
        h = self.header
        self.sections = [SH.unpack_from(data,h[6] + i*h[11]) for i in range(h[12])]
        self.segments = [PH.unpack_from(data,h[5] + i*h[9]) for i in range(h[10])]
        strings = self.sections[h[13]]
        self.names = [data[strings[4]+s[0]:].split(b"\0",1)[0].decode() for s in self.sections]

    def section(self, name):
        return self.sections[self.names.index(name)]

    def shpos(self, name):
        return self.header[6] + SH.size*self.names.index(name)


def pack_words(*values):
    return b"".join(WORD.pack(n) for n in values)


def deny_mprotect():
    class Filter(ctypes.Structure):
        _fields_ = [("code",ctypes.c_ushort),("jt",ctypes.c_ubyte),("jf",ctypes.c_ubyte),("k",ctypes.c_uint)]
    class Program(ctypes.Structure):
        _fields_ = [("length",ctypes.c_ushort),("insns",ctypes.POINTER(Filter))]
    insns = (Filter*4)(Filter(0x20,0,0,0), Filter(0x15,0,1,10),
                       Filter(0x06,0,0,0x00050000|errno.EPERM),Filter(0x06,0,0,0x7fff0000))
    libc = ctypes.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0) or libc.prctl(22,2,ctypes.byref(Program(4,insns)),0,0):
        raise OSError(ctypes.get_errno(),"seccomp")


def run_loader(image, folder, data, expected="Ok", *, fail=0, deny=False, observe=False, as_limit=None):
    (folder/"image.elf").write_bytes(data)
    def setup():
        if as_limit is not None:
            resource.setrlimit(resource.RLIMIT_AS,(as_limit,as_limit))
        if deny:
            deny_mprotect()
    args = dict(cwd=folder, bufsize=0, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                preexec_fn=setup if deny or as_limit is not None else None)
    with subprocess.Popen([image],**args) as proc:
        request = pack_words(len(data),fail,int(observe))
        if observe:
            proc.stdin.write(request)
            proc.stdin.flush()
            assert select.select([proc.stdout],[],[],15)[0], "publication timeout"
            first = b""
            while len(first) < 56:
                assert select.select([proc.stdout],[],[],15)[0], "incomplete publication"
                chunk = proc.stdout.read(56-len(first))
                if not chunk:
                    break
                first += chunk
                if len(first) >= 8:
                    assert WORD.unpack_from(first)[0] == 1, first
            assert len(first) == 56 and WORD.unpack_from(first)[0] == 1, first
            maps = Path(f"/proc/{proc.pid}/maps").read_text()
            anonymous = sorted(set(line.split()[1] for line in maps.splitlines() if len(line.split()) == 5))
            assert {"r-xp","rw-p"} <= set(anonymous) and "rwxp" not in anonymous, maps
            raw, err = proc.communicate(pack_words(0), timeout=30)
            raw = first+raw
        else:
            anonymous = []
            raw, err = proc.communicate(request,timeout=30)
    assert proc.returncode == 0 and not err, (expected,proc.returncode,raw.hex(),err)
    words = [n for n, in struct.iter_unpack("<Q",raw)]
    trailer = [2,STATES.index(expected),0,0]
    if expected != "Ok":
        assert words == trailer, (expected,words)
        return {"status":expected,"published":False,"live":0,"pending":0}
    assert words[-4:] == trailer and words[0] == 1, words
    _, kind, sections, count, symbols, patches, entry = words[:7]
    pos = 7+count*8
    assert len(words) == pos+patches*4+4
    areas = [words[n:n+8] for n in range(7,pos,8)]
    relocs = [words[n:n+4] for n in range(pos,len(words)-4,4)]
    for _,_,_,_,rights,_,write_denied,exec_denied in areas:
        assert (write_denied,exec_denied) == (int(rights != 3),int(rights != 5))
    return {"kind":kind,"sections":sections,"symbols":symbols,"entry":entry,"areas":areas,
            "patchedWords":relocs,"anonymousPermissions":anonymous,"live":0,"pending":0}


def assemble(folder, name, src):
    source, obj = folder/(name+".s"),folder/(name+".o")
    source.write_text(src)
    tool("as","--64","-o",obj,source)
    return obj


def qualify(folder, image, inputs):
    empty = assemble(folder,"minimal",".text\n.byte 42\n").read_bytes()
    result = {"minimal":run_loader(image,folder,empty)}
    obj = assemble(folder,"sections",OBJECT)
    data = obj.read_bytes()
    table = Tables(data)
    # Reproduce only the documented guest placement. GNU ld computes relocation values.
    address = 0x100000
    layout = {}
    commands = []
    for name,s in zip(table.names,table.sections):
        if s[2]&2:
            layout[name] = address
            if s[5]:
                ph = "text" if s[2]&4 else ("data" if s[2]&1 else "ro")
                commands.append(f"{name} {address:#x} : {{ *({name}) }} :{ph}")
            address += ((s[5]+4095)//4096)*4096
    # Declare segments per individual output section, preserving its virtual order.
    phdrs = []
    mapped = []
    for index,command in enumerate(commands):
        text, role = command.rsplit(":",1)
        flags = {"text":5,"data":6,"ro":4}[role]
        phdrs.append(f"p{index} PT_LOAD FLAGS({flags});")
        mapped.append(f"{text}:p{index}")
    script = folder/"layout.ld"
    script.write_text("ENTRY(entry)\nPHDRS { "+" ".join(phdrs)+" }\nSECTIONS {\n"+"\n".join(mapped)+"\n}\n")
    exe = folder/"linked"
    tool("ld","-T",script,"-o",exe,obj)
    linked = exe.read_bytes()
    lt = Tables(linked)
    readelf = tool("readelf","-Wr",obj)
    expected_kinds = {"R_X86_64_64","R_X86_64_PC32","R_X86_64_PLT32","R_X86_64_32","R_X86_64_32S"}
    assert set(re.findall(r"R_X86_64_\w+",readelf)) == expected_kinds
    symout = tool("readelf","-Ws",obj)
    assert all(key in symout for key in ("LOCAL","GLOBAL","WEAK","HIDDEN","SECTION","UND","datum","optional"))
    result["object"] = rel = run_loader(image,folder,data)
    assert rel["sections"] == len(table.sections) and rel["symbols"] == table.section(".symtab")[5]//SYM.size
    assert len(rel["patchedWords"]) == 7
    sections = [n for n,s in zip(table.names,table.sections) if s[2]&2 and s[5]]
    assert len(rel["areas"]) == len(sections)
    for name,area in zip(sections,rel["areas"]):
        s = lt.section(name)
        record = b"\0"*s[5] if s[1] == 8 else linked[s[4]:s[4]+s[5]]
        assert area[0] == layout[name] and area[3] == len(record) and area[5] == zlib.adler32(record)
    for n, off, width, observed in rel["patchedWords"]:
        s = lt.section(sections[n])
        assert observed == int.from_bytes(linked[s[4]+off:s[4]+off+width],"little")
    result["executable"] = loaded = run_loader(image,folder,linked,observe=True)
    headers = tool("readelf","-Wl",exe)
    assert headers.count(" LOAD ") == len(lt.segments) == len(loaded["areas"]) and loaded["entry"] == lt.header[4]
    assert any(p[6]>p[5] for p in lt.segments)
    for p,area in zip(lt.segments,loaded["areas"]):
        _,flags,off,addr,_,fs,ms,_ = p
        expected = linked[off:off+fs]+b"\0"*(ms-fs)
        rights = {4:1,5:5,6:3}[flags]
        assert area[:6] == [addr,off,fs,ms,rights,zlib.adler32(expected)]
    # Exercise an unaligned virtual start and a file-backed prefix with a BSS tail.
    script.write_text("ENTRY(entry)\nPHDRS { x PT_LOAD FLAGS(5); d PT_LOAD FLAGS(6); }\n"
                      "SECTIONS { .text 0x200125 : { *(.text) *(.rodata) } :x\n"
                      ".data 0x202008 : { *(.data) } :d\n.bss : { *(.bss) } :d }\n")
    retained = folder/"retained"
    tool("ld","--emit-relocs","-T",script,"-o",retained,obj)
    more = retained.read_bytes()
    extra = Tables(more)
    result["unalignedWithRelocations"] = mixed = run_loader(image,folder,more)
    assert len(mixed["patchedWords"]) == 7 and extra.segments[0][3] % 4096
    assert 0 < extra.segments[1][5] < extra.segments[1][6]
    for p,area in zip(extra.segments,mixed["areas"],strict=True):
        payload = more[p[2]:p[2]+p[5]]+b"\0"*(p[6]-p[5])
        assert area[5] == zlib.adler32(payload)
    inputs.update({"ok/minimal.o":empty,"ok/sections.o":data,"ok/segments.elf":linked,
                   "ok/retained-rela.elf":more})
    result["gnuTools"] = {"as":tool("as","--version").splitlines()[0],
                          "ld":tool("ld","--version").splitlines()[0],"relocations":readelf,"symbols":symout,
                          "segments":headers,"objectSHA256":hashlib.sha256(data).hexdigest(),
                          "executableSHA256":hashlib.sha256(linked).hexdigest()}
    return result,data,linked


def malformed(folder, image, obj, exe, inputs):
    failures = {}
    def check(name, blob, result, **opts):
        failures[name] = run_loader(image,folder,blob,result,**opts)
        member = "errors/"+name+".elf"
        inputs[member] = blob
        failures[name].update(input=member,failOnMapping=opts.get("fail",0),denyMprotect=opts.get("deny",False))
    def changed(src, offset, fmt, value):
        b = bytearray(src)
        struct.pack_into("<"+fmt,b,offset,value)
        return bytes(b)
    rt, et = Tables(obj),Tables(exe)
    check("magic",changed(obj,0,"B",0),"InvalidMagic")
    check("class",changed(obj,4,"B",1),"UnsupportedClass")
    check("architecture",changed(obj,18,"H",183),"UnsupportedMachine")
    check("header-size",changed(obj,52,"H",63),"InvalidHeader")
    check("section-table",changed(obj,58,"H",63),"InvalidSection")
    check("symbol-table",changed(obj,rt.shpos(".symtab")+56,"Q",16),"InvalidSection")
    check("string-table-index",changed(obj,rt.shpos(".symtab")+40,"I",0xffffffff),"InvalidSection")
    ppos = et.header[5]
    check("segment-outside",changed(exe,ppos+8,"Q",len(exe)+4096),"BoundsViolation")
    check("address-overflow",changed(exe,ppos+16,"Q",(1<<64)-1),"BoundsViolation")
    check("table-offset-overflow",changed(obj,40,"Q",(1<<64)-8),"BoundsViolation")
    check("alignment",changed(exe,ppos+48,"Q",3),"AlignmentViolation")
    check("segment-overlap",changed(exe,ppos+PH.size+16,"Q",et.segments[0][3]),"InvalidSegment")
    # Distinct byte intervals of incompatible rights still cannot share a guest page.
    near = changed(exe,ppos+PH.size+48,"Q",1)
    near = changed(near,ppos+PH.size+16,"Q",et.segments[0][3]+16)
    check("shared-guest-page",near,"InvalidSegment")
    table = rt.section(".symtab")
    entries = [SYM.unpack_from(obj,table[4]+off) for off in range(0,table[5],SYM.size)]
    names = rt.sections[table[6]]
    symnames = [obj[names[4]+s[0]:].split(b"\0",1)[0] for s in entries]
    check("out-of-range-symbol-name",changed(obj,table[4]+SYM.size*symnames.index(b"datum"),"I",0xffffffff),"InvalidSymbol")
    check("unknown-external",assemble(folder,"missing",".data\n.quad external\n").read_bytes(),"UndefinedSymbol")
    check("unused-undefined",assemble(folder,"unused",".global missing\n.text\n.byte 42\n").read_bytes(),"UndefinedSymbol")
    check("duplicate",changed(obj,table[4]+SYM.size*symnames.index(b"datum"),"I",entries[symnames.index(b"entry")][0]),"DuplicateSymbol")
    rel = rt.section(".rela.data")
    check("unknown-relocation",changed(obj,rel[4]+8,"I",0xffffffff),"UnsupportedRelocation")
    rels = [RELA.unpack_from(obj,rel[4]+i) for i in range(0,rel[5],RELA.size)]
    pc = next(i for i,r in enumerate(rels) if r[1]&0xffffffff == 2)
    check("relocation-overflow",changed(obj,rel[4]+pc*RELA.size+16,"q",(1<<63)-1),"RelocationOverflow")
    check("relocation-bounds",changed(obj,rel[4],"Q",rt.section(".data")[5]-1),"BoundsViolation")
    check("entry",changed(exe,24,"Q",0),"InvalidEntryPoint")
    check("writable-executable",changed(exe,ppos+4,"I",7),"InvalidSegment")
    check("mapping-denied-after-first",exe,"MappingFailed",fail=2)
    check("mprotect-denied",exe,"PermissionDenied",deny=True)

    # Keep the file, snapshot, first PT_LOAD and relocation metadata small.
    # Only the second PT_LOAD request is larger than the entire address-space limit.
    small = inputs["ok/retained-rela.elf"]
    source = Tables(small)
    first, second = source.segments
    limit = 6<<20
    memsz = 8<<20
    assert len(small) < limit and first[6]+4096 < limit
    requested = second[3]%4096+memsz
    enlarged = changed(small,source.header[5]+PH.size+40,"Q",memsz)
    control = run_loader(image,folder,small,as_limit=limit)
    expanded = run_loader(image,folder,enlarged)
    assert control["areas"][1][3] == second[6] and expanded["areas"][1][3] == memsz
    expected_data = small[second[2]:second[2]+second[5]]
    assert expanded["areas"][1][5] == zlib.adler32(expected_data+b"\0"*(memsz-len(expected_data)))
    check("mmap-rlimit-as",enlarged,"MappingFailed",as_limit=limit)

    # Observe errno independently. The CJ1 loader reports the typed error.
    probe = os.fork()
    if probe == 0:
        try:
            resource.setrlimit(resource.RLIMIT_AS,(limit,limit))
            mmap.mmap(-1,requested,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS,
                      prot=mmap.PROT_READ|mmap.PROT_WRITE)
        except OSError as error:
            os._exit(error.errno)
        os._exit(0)
    probe_errno = os.waitstatus_to_exitcode(os.waitpid(probe,0)[1])
    assert probe_errno == errno.ENOMEM, probe_errno
    failures["mmap-rlimit-as"].update(addressSpaceLimit=limit,segment=2,mmapBytes=requested,
                                     smallImageUnderLimit="Ok",enlargedImageWithoutLimit="Ok",
                                     independentMmapErrno=probe_errno)
    return failures


def main():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        inputs = {}
        good, obj, linked = qualify(folder,IMAGE,inputs)
        bad = malformed(folder,IMAGE,obj,linked,inputs)
        inputs["rejections.json"] = (json.dumps(bad,indent=2,sort_keys=True)+"\n").encode()
        archive = EVIDENCE.with_name("r14-elf-inputs.zip")
        write_archive(archive, inputs)
    manifest = json.loads(Path(str(IMAGE)+".manifest.json").read_bytes())
    result = {"status":"Accepted","elf":sha(IMAGE),"buildID":manifest["buildID"],
              "sourceFiles":manifest["sourceFiles"],"test":sha(Path(__file__)),
              "acceptedImages":good,"rejections":bad,"inputArchive":sha(archive)}
    EVIDENCE.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted native ELF64 loader, binutils relocation/segment comparison and",len(bad),"rejections")


if __name__ == "__main__":
    main()
