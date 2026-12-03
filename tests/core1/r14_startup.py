"""Verify Linux startup, static storage, positioned I/O and actual page protections."""
import argparse
import ctypes as ct
import errno
import json
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha


EXAMPLE = ROOT / "examples/system-machine/freestanding.cj1"
EVIDENCE = ROOT / "evidence/core1"
W = ct.c_uint64


def deny_syscall(nr, error):
    """Install a permanent errno response in this qualification child only."""
    class Filter(ct.Structure):
        _fields_ = [("code",ct.c_ushort), ("jt",ct.c_ubyte), ("jf",ct.c_ubyte), ("k",ct.c_uint32)]
    class Program(ct.Structure):
        _fields_ = [("len",ct.c_ushort), ("filter",ct.POINTER(Filter))]
    rules = (Filter*4)(Filter(0x20,0,0,0),Filter(0x15,0,1,nr),
                       Filter(6,0,0,0x50000|error),Filter(6,0,0,0x7fff0000))
    libc = ct.CDLL(None,use_errno=True)
    assert libc.prctl(38,1,0,0,0)==0 and libc.prctl(22,2,ct.byref(Program(4,rules)),0,0)==0,ct.get_errno()


def startup(image,work):
    declarations = subprocess.check_output(["readelf","-lWSs",image],text=True)
    symbols = subprocess.check_output(["nm","-n",image],text=True).splitlines()
    addresses = {n:int(a,16) for a,_,n in (line.split() for line in symbols)}
    assert addresses["aura_entry_boot"] == addresses["_start"]
    assert "INTERP" not in declarations and "DYNAMIC" not in declarations
    assert not subprocess.check_output(["nm","-u",image])
    for section,kind in ((".text","PROGBITS"),(".rodata","PROGBITS"),(".data","PROGBITS"),(".bss","NOBITS")):
        assert any(section+" " in row and kind in row for row in declarations.splitlines()),section
    opcodes=subprocess.check_output(["objdump","-d",image],text=True)
    assert "syscall" in opcodes and "aura_machine_start_capture" in opcodes
    def run(args,preexec=None):
        p=subprocess.run([image,*args],cwd=work,capture_output=True,timeout=20,preexec_fn=preexec)
        assert p.returncode==0 and not p.stderr,(p.returncode,p.stderr)
        return [n for n, in struct.iter_unpack("<Q",p.stdout)]
    base=run([])
    assert base==[1,0,65555,0,42],base
    path=work/"f"
    wide=(1<<32)+16
    def check_io(interrupted):
        path.write_bytes(b"abc")
        observed=run(["io"],(lambda: deny_syscall(17,errno.EINTR)) if interrupted else None)
        initial=[2,0,65555,0,42,3,0,0,0,0,0,1,0,0,1,0,0]
        tail=[0,errno.EINTR,10,0] if interrupted else [1,0,0,165]
        assert observed==initial+tail+[0,0,7,0,0,8],observed
        with path.open("rb") as f:
            assert f.read(4)==b"abca"
            f.seek(wide)
            assert f.read(2)==b"\xa5"
        assert path.stat().st_size==wide+1
        return observed
    return {"entry":addresses["_start"],"startup":base,"io":check_io(False),
            "interrupted":check_io(True),"sparseFileLength":wide+1}


def protection(work):
    # One known, page-isolated function in this test object. Its initial code
    # comes from the system assembler and is never supplied by an ELF input.
    asm=work/"marker.s"
    asm.write_text('.text\n.p2align 12\n.globl marker\n.type marker,@function\nmarker:\nmov $42,%eax\nret\n.size marker,.-marker\n.p2align 12\n.section .note.GNU-stack,"",@progbits\n')
    shared=work/"regions.so"
    subprocess.run(["cc","-O2","-shared","-fPIC",ROOT/"runtime/machine_regions.c",asm,"-o",shared],check=True)
    lib=ct.CDLL(str(shared))
    lib.aura_region_base.argtypes=[W,W,W,W,ct.c_void_p]
    lib.aura_machine_access.argtypes=[ct.POINTER(W),W,W,W,W]
    lib.aura_machine_protect.argtypes=[ct.POINTER(W),W,W]
    def op(code,*words):
        result=W()
        lib.aura_region_op(ct.byref(result),code,(W*len(words))(*words))
        return result.value
    owner,ticket,rc=W(),W(),W()
    assert op(1,ct.addressof(owner),4096,4096,3,0)==0
    view=(W*3)()
    assert lib.aura_region_base(owner.value,0,1,1,view)==0
    def flags():
        for row in Path("/proc/self/maps").read_text().splitlines():
            interval,flags,*_=row.split()
            start,end=(int(i,16) for i in interval.split("-"))
            if start<=view[0]<end:
                return flags[:3]
        raise AssertionError("mapping disappeared")
    def access(rights):
        lib.aura_machine_access(ct.byref(rc),owner.value,0,1,rights)
        return rc.value
    def protect(rights):
        lib.aura_machine_protect(ct.byref(rc),owner.value,rights)
        return rc.value
    def child(fn,expected_signal=0):
        pid=os.fork()
        if pid==0:
            try:
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                fn()
                os._exit(0)
            except BaseException:
                os._exit(80)
        _,status=os.waitpid(pid,0)
        assert os.waitstatus_to_exitcode(status)==-expected_signal,(status,expected_signal)
    def refuse():
        deny_syscall(10,errno.EACCES)
        assert protect(5)==10 and op(13)==errno.EACCES and flags()=="rw-" and access(4)==9
    child(refuse)
    assert flags()=="rw-" and access(4)==9 and protect(7)==9
    assert protect(5)==0 and flags()=="r-x" and access(4)==0 and access(2)==9
    assert protect(3)==9
    child(lambda: ct.memset(view[0],1,1),signal.SIGSEGV)
    assert lib.marker()==42
    def nx():
        address=ct.cast(lib.marker,ct.c_void_p).value
        assert address%4096==0
        assert ct.CDLL(None).mprotect(ct.c_void_p(address),4096,1)==0
        lib.marker()
    child(nx,signal.SIGSEGV)
    assert op(6,ct.addressof(owner),ct.addressof(ticket))==0 and lib.aura_region_finished()==0
    return {"before":"rw-","after":"r-x","writeToSealed":"SIGSEGV","executeKnownNxFunction":"SIGSEGV",
            "wxRejected":True,"failedProtectErrno":errno.EACCES,"liveAtExit":0}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--elf",type=Path,default=ROOT/"build/core1/r14/freestanding")
    args=ap.parse_args()
    image=args.elf.absolute()
    with TemporaryDirectory() as temp:
        work=Path(temp)
        result={"status":"Accepted","elf":sha(image),"test":sha(Path(__file__)),"source":sha(EXAMPLE),
                "buildID":load(Path(str(image)+".manifest.json"))["buildID"],
                "linux":startup(image,work),"protection":protection(work)}
    (EVIDENCE/"r14-startup.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted Linux entry, static storage, 64-bit file I/O and page protections")


if __name__=="__main__":
    main()
