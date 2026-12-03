"""Exercise the Linux failure boundary and an fd-before-mapping cleanup order."""
import ctypes as ct
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT,sha


Word=ct.c_uint64
ANON,OPEN,FILE,RESIZE,CLOSE,RETRY,PARK,ERRNO,COLLECT=1,2,3,4,6,7,8,13,16
OK,BORROWED,PENDING,UNCERTAIN=0,13,14,15


def api(image):
    lib=ct.CDLL(str(image))
    lib.aura_region_op.argtypes=(ct.c_void_p,Word,ct.POINTER(Word))
    lib.aura_region_drop.argtypes=(Word,)
    lib.aura_region_finished.restype=Word
    def op(code,*args):
        packed=(Word*len(args))(*(ct.addressof(a) if not isinstance(a,int) else a for a in args))
        out=Word()
        lib.aura_region_op(ct.byref(out),code,packed)
        return out.value
    return lib,op


def file_owner(op):
    name=ct.create_string_buffer(b"region.bin")
    resource=Word()
    assert op(OPEN,resource,name,10,3,0,len(name))==OK and resource.value
    return resource


def group(op,lib):
    file=file_owner(op)
    mapping,ticket=Word(),Word()
    assert op(FILE,mapping,file,4096,4096,3,0,4)==OK
    # User record declared its fd AFTER its owned mapping. Reverse-order
    # destructors therefore submit the blocked fd before the dependent map.
    lib.aura_region_drop(file.value)
    lib.aura_region_drop(mapping.value)
    assert op(COLLECT,ticket)==PENDING and ticket.value==file.value
    assert op(RETRY,ticket)==PENDING and ticket.value==mapping.value
    assert op(RETRY,ticket)==OK and ticket.value==0 and not lib.aura_region_finished()
    return {"originalHead":file.value,"deferredChild":mapping.value,"finalOutstanding":0}


def close_failure(op,lib):
    file=file_owner(op)
    path=str(Path("region.bin").resolve())
    entries=Path("/proc/self/fd")
    fd=next(int(f.name) for f in entries.iterdir() if f.is_symlink() and os.readlink(f)==path)
    # Simulate an external provider invalidating its underlying descriptor.
    # Linux itself must report EBADF to the subsequent close(2).
    os.close(fd)
    ticket=Word()
    assert op(CLOSE,file,ticket)==UNCERTAIN and not file.value and ticket.value
    assert op(ERRNO)==errno.EBADF
    replacement=os.open("region.bin",os.O_RDONLY)
    try:
        assert replacement==fd
        assert op(RETRY,ticket)==UNCERTAIN
        assert os.fstat(replacement).st_size==4096
        assert op(PARK,ticket)==OK and lib.aura_region_finished()==76
    finally:
        os.close(replacement)
    return {"errno":errno.EBADF,"reusedDescriptorStillOpen":True,"quarantineExit":76}


def reject_unmap():
    # Filter only this disposable test process. Linux returns ENOMEM before
    # dispatching munmap; mmap, mincore, ordinary I/O and process exit continue.
    class Filter(ct.Structure):
        _fields_=[("code",ct.c_ushort),("yes",ct.c_ubyte),("no",ct.c_ubyte),("constant",ct.c_uint32)]
    class Program(ct.Structure):
        _fields_=[("length",ct.c_ushort),("insns",ct.POINTER(Filter))]
    filters=(Filter*4)(Filter(0x20,0,0,0),Filter(0x15,0,1,11),
                       Filter(0x06,0,0,0x00050000|errno.ENOMEM),Filter(0x06,0,0,0x7fff0000))
    libc=ct.CDLL(None,use_errno=True)
    assert libc.prctl(38,1,0,0,0)==0,ct.get_errno()
    assert libc.prctl(22,2,ct.byref(Program(len(filters),filters)),0,0)==0,ct.get_errno()


def unmap_failure(op,lib):
    mapping,ticket=Word(),Word()
    assert op(ANON,mapping,4096,4096,3,0)==OK
    original=mapping.value
    view=(Word*3)()
    lib.aura_region_base.argtypes=(Word,Word,Word,Word,ct.c_void_p)
    assert lib.aura_region_base(original,0,4096,1,ct.byref(view))==OK
    reject_unmap()
    assert op(CLOSE,mapping,ticket)==PENDING and ticket.value==original and mapping.value==0
    assert op(ERRNO)==errno.ENOMEM
    resident=(ct.c_ubyte*1)()
    assert ct.CDLL(None).mincore(ct.c_void_p(view[0]),4096,resident)==0
    assert op(PARK,ticket)==OK and lib.aura_region_finished()==76
    return {"errno":errno.ENOMEM,"retainedIdentity":original,"kernelMappingExists":True}


def file_alias(op,lib):
    path=Path("region.bin")
    path.write_bytes(b"A"+bytes(8191))
    f,g=file_owner(op),file_owner(op)
    left,right,extra,ticket=Word(),Word(),Word(),Word()
    assert op(FILE,left,f,4096,4096,3,0,0)==OK
    assert op(FILE,extra,g,4096,4096,1,0,0)==BORROWED and not extra.value
    assert op(FILE,right,g,4096,4096,1,4096,0)==OK
    assert op(RESIZE,left,8192)==BORROWED and op(11,left)==4096
    view=(Word*3)()
    lib.aura_region_base.argtypes=(Word,Word,Word,Word,ct.c_void_p)
    assert lib.aura_region_base(left.value,0,1,1,ct.byref(view))==OK
    assert ct.string_at(view[0],1)==b"A"
    assert op(CLOSE,left,ticket)==OK
    assert op(FILE,extra,f,4096,4096,1,4096,0)==OK
    for item in (extra,right,f,g):
        assert op(CLOSE,item,ticket)==OK
    assert lib.aura_region_finished()==0
    return {"overlappingWrite":BORROWED,"growthConflict":BORROWED,"disjointRanges":OK,
            "overlappingReaders":OK,"preservedByte":65}


def local_authority(op,lib):
    storage=(Word*2)(5,8)
    mutable=(Word*3)(ct.addressof(storage),16,0)
    scope,other=Word(),Word()
    raw,token,restored=(Word*8)(),(Word*8)(),(Word*8)()
    get_raw,get_token,restore,read,write=19,21,22,24,25
    typ=42
    assert op(get_raw,raw,mutable,typ,8,3,scope)==OK and scope.value
    assert op(get_token,token,raw)==OK
    assert op(restore,restored,mutable,token,1,3,typ,3,other)==4
    assert op(restore,restored,mutable,token,1,3,typ,1,scope)==9
    assert op(restore,restored,mutable,token,1,1,typ,1,scope)==OK
    value=Word(123)
    assert op(write,restored,value,typ,8,8)==9 and storage[0]==5
    assert op(read,value,restored,typ,8,8)==OK and value.value==5
    # Cast an unaligned byte subrange into U64; alignment depends on the
    # native base address, not just offset zero in the newly scoped window.
    odd=(Word*3)(ct.addressof(storage)+1,10,0)
    narrow=(Word*8)()
    assert op(get_raw,narrow,odd,8,1,1,scope)==OK
    assert op(23,restored,narrow,1,typ,8,8)==3
    first=raw[0]
    lib.aura_region_end_local(ct.byref(scope))
    assert scope.value==0
    assert op(get_raw,raw,mutable,typ,8,3,scope)==OK and raw[0]!=first
    assert op(restore,restored,mutable,token,1,3,typ,3,scope)==5
    lib.aura_region_end_local(ct.byref(scope))
    assert lib.aura_region_finished()==0
    return {"sameAddressNewIdentity":True,"otherScope":4,"readonly":9,"alignment":3,"expired":5}


def main():
    scenarios={"dependencyOrder":group,"closeErrno":close_failure,"unmapErrno":unmap_failure,
               "sameFileDistinctOwners":file_alias,"lexicalRaw":local_authority}
    if len(sys.argv)>1:
        lib,op=api(sys.argv[2])
        print(json.dumps(scenarios[sys.argv[1]](op,lib)))
        return
    with TemporaryDirectory() as tmp:
        directory=Path(tmp)
        (directory/"region.bin").write_bytes(bytes(4096))
        library=directory/"provider.so"
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",
                        ROOT/"runtime/regions.c","-o",library],check=True)
        observations={}
        for name in scenarios:
            run=subprocess.run([sys.executable,Path(__file__).resolve(),name,library],cwd=directory,
                               capture_output=True,timeout=30)
            assert not run.returncode,(name,run.stderr)
            observations[name]=json.loads(run.stdout)
        result={"status":"Accepted","source":sha(ROOT/"runtime/regions.c"),"test":sha(Path(__file__)),
                "observations":observations}
    (ROOT/"evidence/core1/r13-provider.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted mapping and descriptor failure boundaries, dependency-first cleanup")


if __name__=="__main__":
    main()
