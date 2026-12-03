"""Q2 and Q6: independent file, mapping, descriptor and binary-protocol observations."""
import argparse
import errno
import json
import os
from pathlib import Path
import select
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_package import canonical, digest, write_archive
from r16_suite import ROOT, EVIDENCE, cli, load, sha
from r14_startup import deny_syscall


WORD=struct.Struct("<Q")
EVENT=struct.Struct("<4Q")
PAGE=4096
SOURCES={"q2":"examples/memory-regions/page-pool-project.cj1","q6":"examples/system-machine/freestanding.cj1"}


def read_exact(stream,count):
    result=bytearray()
    while len(result)<count:
        assert select.select([stream],[],[],15)[0],"child did not reach observation point"
        chunk=os.read(stream.fileno(),count-len(result))
        assert chunk,"child terminated before observation"
        result.extend(chunk)
    return bytes(result)


def observations(pid,path):
    root=Path("/proc")/str(pid)
    fds=[p for p in (root/"fd").iterdir() if os.readlink(p)==str(path)]
    maps=[]
    for row in (root/"maps").read_text().splitlines():
        fields=row.split(maxsplit=5)
        if len(fields)==6 and fields[5]==str(path):
            start,end=map(lambda n:int(n,16),fields[0].split("-"))
            maps.append({"size":end-start,"rights":fields[1],"offset":int(fields[2],16)})
    return {"fds":len(fds),"mappings":maps}


def pool_case(image,work,policy):
    path=work/"region.bin"
    expected=bytearray([0x5a])*(4*PAGE)
    path.write_bytes(expected)
    a,b,new=0x1122334455667788,0xaabbccddeeff1100,0x23456789ffeeddcc
    rows=[]
    with subprocess.Popen([image],cwd=work,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          bufsize=0) as child:
        def send(*values):
            child.stdin.write(b"".join(WORD.pack(n) for n in values))
        def record(wanted):
            row=EVENT.unpack(read_exact(child.stdout,EVENT.size))
            assert row==wanted,(row,wanted)
            rows.append(list(row))
        try:
            send(policy,a,b)
            record((1,0,0,1))
            record((2,0,1,1))
            record((3,0,4*PAGE,2))
            WORD.pack_into(expected,0,a)
            WORD.pack_into(expected,PAGE,b)
            assert path.read_bytes()==expected
            active=observations(child.pid,path)
            mapped=[{"size":4*PAGE,"rights":"rw-s","offset":0}]
            assert active=={"fds":1,"mappings":mapped},active
            before=digest(expected)
            send(new)
            record((4,0,0,2))
            record((5,5,0,0))  # The original slot-0 right is stale after reissue.
            record((6,14 if policy else 0,1,int(bool(policy))))
            WORD.pack_into(expected,0,new)
            assert path.read_bytes()==expected
            after_release=observations(child.pid,path)
            assert after_release=={"fds":1,"mappings":mapped if policy else []},after_release
            send(0)
            record((7,0,0,0))
            closed=observations(child.pid,path)
            assert closed=={"fds":0,"mappings":[]},closed
            send(0)
            tail,errors=child.communicate(timeout=15)
            assert child.returncode==0 and not tail and not errors
        finally:
            if child.poll() is None:
                child.kill()
    return {"input":[policy,a,b,new,0,0],"pageBytes":PAGE,"firstEpoch":before,"secondEpoch":digest(expected),
            "expected":{"slots":[0,1,0],"generations":[1,1,2],"staleStatus":5,"liveAtExit":0,
                        "remainingAtRelease":int(bool(policy))},"events":rows,"kernel":{"active":active,
            "afterRelease":after_release,"closed":closed},"exit":0}


def file_cases(image,work):
    path=work/"f"
    wide=2**32+16
    prefix=[2,0,65555,0,42]
    def run(raw,*,denied=None,exit_code=0):
        if raw is not None:
            path.write_bytes(raw)
        process=subprocess.run([image,"io"],cwd=work,capture_output=True,timeout=15,
                               preexec_fn=(lambda:deny_syscall(*denied)) if denied else None)
        assert process.returncode==exit_code and not process.stderr,(process.returncode,process.stderr)
        return [n for n, in struct.iter_unpack("<Q",process.stdout)]
    result={}
    for name,raw,denied,exit_code in (("short-read",b"abc",None,0),("empty",b"",None,0),
                                      ("interrupted",b"abc",(17,errno.EINTR),0),
                                      ("close-refused",b"abc",(3,errno.EINTR),76)):
        actual=run(raw,denied=denied,exit_code=exit_code)
        partial=len(raw)
        observed_byte=raw[:1] or b"\x00"
        pread=[0,errno.EINTR,10,0] if denied and denied[0]==17 else [1,0,0,165]
        expected=prefix+[partial,0,0,0,0,0,1,0,0,1,0,0]+pread+[0,0,7,0,0,8]
        assert actual==expected,(name,actual,expected)
        with path.open("rb") as reader:
            first=reader.read(partial+1)
            assert first==raw+observed_byte
            reader.seek(wide-1)
            assert reader.read(3)==b"\x00\xa5"
        assert path.stat().st_size==wide+1
        result[name]={"inputBytes":raw.hex(),"requestBytes":8,"expected":expected,"observed":actual,"exit":exit_code,
                      "firstBytes":first.hex(),"sparseExtent":wide+1,"tail":"00a5","deniedSyscall":denied}
    path.unlink()
    absent=run(None,exit_code=1)
    assert absent==prefix and not path.exists()
    result["missing-file"]={"expected":prefix,"observed":absent,"exit":1}
    return result


def main(case,output):
    source=ROOT/SOURCES[case]
    image=(output or ROOT/f"build/core1/r19/{case}/program").absolute()
    build=cli("build",source,"--output",image)
    verify=cli("verify",image,"--source",source,"--build-id",build["buildID"])
    with TemporaryDirectory(prefix=f"aura-r19-{case}-") as temp:
        work=Path(temp)
        cases=({"normal":pool_case(image,work,0),"release-refused":pool_case(image,work,4)}
               if case=="q2" else file_cases(image,work))
    parts=Path(str(image)+".build")
    entry=load(source)
    files={case+"/program":image.read_bytes(),case+"/program.manifest.json":Path(str(image)+".manifest.json").read_bytes(),
           case+"/source/"+source.name:source.read_bytes()}
    for module in entry["modules"]:
        if "source" in module:
            path=source.parent/module["source"]
            files[case+"/source/"+path.name]=path.read_bytes()
    files.update({case+"/program.build/"+p.name:p.read_bytes() for p in parts.iterdir()})
    archive=EVIDENCE/f"r19-{case}-products.zip"
    write_archive(archive,files)
    result={"format":"AURA.R19.LinuxQualification/1","status":"Accepted","case":case.upper(),"source":SOURCES[case],
            "sourceHash":sha(source),"sourceFiles":load(Path(str(image)+".manifest.json"))["sourceFiles"],
            "profile":entry["project"]["requires"],"buildID":build["buildID"],"elf":sha(image),"verify":verify,
            "cases":cases,"archive":sha(archive),"test":sha(Path(__file__))}
    (EVIDENCE/f"r19-{case}.json").write_bytes(canonical(result)+b"\n")
    print("Accepted",case.upper(),build["buildID"],sha(image),flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case",choices=SOURCES)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    main(args.case,args.output)
