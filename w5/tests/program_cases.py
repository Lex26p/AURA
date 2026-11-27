"""Standalone W5 process tests. The observer provides descriptors and compares raw results."""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w5.tests.programs import EXAMPLES
from w1.wire import cj1

# Fixed source values, defined independently of the bootstrap selector and evaluator.
OUTPUT = bytes(range(251))*16 + bytes(range(81))
CASES={
    "A-hello": (0,b"",[], "entry and process exit"),
    "B-arithmetic": (73,b"",[], "(46001 × 271 − 12466210) + 12"),
    "C-branch": (146,b"",[], "two paths across the U32 sign-bit boundary"),
    "D-loop": (13,b"",[], "four loop iterations adding three"),
    "E-functions": (54,b"",[], "two nested additions to 40"),
    "F-modules": (109,b"",[], "U32 selection from nine arguments, 193 − preserved 84"),
    "G-arrays": (181,b"",["Bounds"], "index 1 stored, index 3 rejected, index 1 unchanged"),
    "H-records": (217,b"",[], "returned record, fields before and after a U32"),
    "I-ownership": (98,b"",[], "move, stack initialization, scoped borrowed read"),
    "J-errors": (43,b"O\x00U\x00B\x00",["Overflow","Underflow","Bounds"], "one marker on each handled error path"),
    "K-memory": (199,b"",[], "original static byte 53 plus updated stack byte 146"),
    "L-external": (23,OUTPUT+b"W\x00",[], "4097-byte write followed by a separate marker"),
}

def equal(got,wanted,context):
    if got!=wanted:raise AssertionError(f"{context}: expected {str(wanted)[:300]}, observed {str(got)[:300]}")

def digest(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()

def execute(exe, *, stdout=subprocess.PIPE, restore_signals=True, preexec_fn=None):
    # An absolute ELF path and an empty environment exclude interpreter/tool lookup.
    start=time.perf_counter_ns()
    proc=subprocess.run([str(exe.resolve())],stdin=subprocess.DEVNULL,stdout=stdout,stderr=subprocess.PIPE,
                        env={},cwd=exe.parent,timeout=10,restore_signals=restore_signals,preexec_fn=preexec_fn)
    elapsed=time.perf_counter_ns()-start
    return proc,elapsed

def observe(exe, expected_exit, expected_bytes):
    p,elapsed=execute(exe)
    equal(p.returncode,expected_exit,"native termination")
    equal(p.stdout,expected_bytes,"all stdout bytes")
    equal(p.stderr,b"","all stderr bytes")
    return {"exitCode":p.returncode,"stdoutHex":p.stdout.hex(),"stderrHex":p.stderr.hex(),"elapsedNS":elapsed,
            "environment":{},"stdin":"/dev/null"}

def packets(exe, chunks, exit_code):
    # Each Linux SOCK_SEQPACKET message is one write transaction, even when
    # concatenating the separate writes would hide the transaction boundaries.
    left,right=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    try:
        p,_=execute(exe,stdout=right)
        right.close()
        left.settimeout(3)
        observed=[]
        while data:=left.recv(65536):
            observed.append(data)
        equal(observed,chunks,"complete ordered write transaction sequence")
        equal((p.returncode,p.stderr),(exit_code,b""),"successful write transactions")
        return {"exitCode":p.returncode,"orderedPacketsHex":[data.hex() for data in observed],"stderrHex":p.stderr.hex()}
    finally:
        left.close();right.close()

def external_faults(exe):
    # The child writes once to a single 4096-byte nonblocking Linux pipe.
    # No consumer drains it before exit. A successful 4097-byte write therefore
    # cannot occur and the kernel must expose a positive short prefix.
    r,w=os.pipe2(os.O_NONBLOCK)
    try:
        cap=fcntl.fcntl(w,fcntl.F_SETPIPE_SZ,4096)
        equal(cap,4096,"test pipe capacity")
        proc,_=execute(exe,stdout=w)
        prefix=os.read(r,len(OUTPUT))
        equal((proc.returncode,proc.stderr,prefix),(24,b"",OUTPUT[:4096]),"short write")
    finally:
        os.close(r);os.close(w)
    proc,_=execute(exe,preexec_fn=lambda:os.close(1))
    equal((proc.returncode,proc.stdout,proc.stderr),(25,b"",b""),"closed descriptor: WriteFailure")
    r,w=os.pipe()
    os.close(r)
    try:
        default,_=execute(exe,stdout=w,restore_signals=True)
        equal((default.returncode,default.stderr),(-signal.SIGPIPE,b""),"default SIGPIPE on a readerless pipe")
        def ignore_sigpipe():
            signal.signal(signal.SIGPIPE,signal.SIG_IGN)
        ignored,_=execute(exe,stdout=w,restore_signals=False,preexec_fn=ignore_sigpipe)
        equal((ignored.returncode,ignored.stderr),(25,b""),"ignored SIGPIPE: EPIPE and WriteFailure")
    finally:
        os.close(w)
    return {"short":{"capacity":cap,"exitCode":24,"stdoutHex":prefix.hex(),"stderrHex":""},
            "closed":{"exitCode":25,"stdoutHex":"","stderrHex":""},
            "defaultSIGPIPE":{"signal":signal.Signals(-default.returncode).name,"stderrHex":""},
            "ignoredSIGPIPE":{"exitCode":ignored.returncode,"stdoutHex":"","stderrHex":""}}

def provenance(exe,source,manifest):
    raw=source.read_bytes()
    obj=json.loads(raw)
    equal(obj["revisionID"],manifest["revision"],"chosen revision")
    equal(obj["revision"]["root"],manifest["root"],"snapshot")
    equal(digest(exe.read_bytes()),manifest["artifactHash"],"exact executable")
    evidence=Path(str(exe)+".build")
    mf=Path(str(exe)+".manifest.json")
    equal(json.loads(mf.read_bytes()),manifest,"persisted build manifest")
    sizes={}
    for name,h in manifest["objects"].items():
        data=(evidence/name).read_bytes()
        equal(digest(data),h,"object digest "+name)
        sizes[name]=len(data)
    mir_model=json.loads((evidence/"module.mir").read_bytes())
    equal(mir_model["mirHash"],manifest["mirHash"],"MIR identity")
    equal(mir_model["oirHash"],manifest["oirHash"],"OIR identity")
    equal(mir_model["sirHash"],manifest["sirHash"],"SIR identity")
    identity_name="aura_build_"+manifest["buildID"].removeprefix("sha256:")
    symtab=subprocess.run(["readelf","--wide","--symbols",str(exe)],capture_output=True,check=True,timeout=10).stdout.decode()
    entries=[line.split() for line in symtab.splitlines() if len(line.split())==8]
    identity,=[s for s in entries if s[-1]==identity_name]
    start,=[s for s in entries if s[-1]=="_start"]
    equal(identity[4:6],["GLOBAL","HIDDEN"],"embedded build label visibility")
    equal(identity[1],start[1],"embedded label points at entry")
    return {"buildID":manifest["buildID"],"embeddedHiddenSymbol":identity_name,"entryAddress":int(identity[1],16),"sourceSHA256":digest(raw),"revision":manifest["revision"],"root":manifest["root"],
            "mirHash":manifest["mirHash"],"artifactHash":manifest["artifactHash"],"objectBytes":sizes,
            "elfBytes":exe.stat().st_size,"manifest":mf.name,"intermediates":evidence.name}

def module_calls(exe,manifest):
    evidence=Path(str(exe)+".build")
    m=json.loads((evidence/"module.mir").read_bytes())
    source=next(f for f in m["functions"] if f["id"][-1]=="run")
    sel=next(f for f in m["functions"] if f["id"][-1]=="select")
    tag=next(f for f in m["functions"] if f["id"][-1]=="tag")
    equal(len(sel["signature"]["parameters"]),9,"callee has nine arguments")
    equal(sel["signature"]["result"],"U32","U32 cross-module return")
    equal(tag["signature"]["result"],"U8","U8 cross-module return")
    abi=sel["plan"]["abi"]["arguments"]
    equal([p["kind"] for p in abi],["register"]*6+["stack"]*3,"SysV register and stack parameters")
    kept="v:saved"
    homes=source["plan"]["values"]
    alive=[k for k,v in source["plan"]["acrossCalls"].items() if kept in v]
    equal(len(alive),2,"computed value survives two subsequent external calls")
    location=homes[kept]
    if location["kind"]=="reg":
        equal(location["reg"] in source["plan"]["saved"],True,"callee-saved physical home")
    else:
        equal(location["kind"],"stack","preserved spill slot")
    # Check the actual unlinked caller ET_REL, independent of MIR descriptions.
    objects=sorted(evidence.glob("unit*.o"))
    equal(len(objects),2,"two compiled module translation units")
    relocation_evidence={}
    for obj in objects:
        listing=subprocess.run(["readelf","--wide","--relocs",str(obj)],capture_output=True,check=True,timeout=10).stdout.decode()
        rows=[line.strip() for line in listing.splitlines() if sel["symbol"] in line or tag["symbol"] in line]
        if rows:relocation_evidence[obj.name]=rows
    equal(sorted(map(len,relocation_evidence.values())),[3],"three external call relocations in one caller object")
    return {"callee":sel["symbol"],"argumentABI":abi,"returns":["U32","U8"],"liveAcross":alive,
            "liveHome":location,"callRelocations":relocation_evidence,"objects":sorted(manifest["objects"])}

def run(out:Path)->dict:
    from w5.driver import build
    out=Path(out).resolve()
    out.mkdir(parents=True,exist_ok=True)
    programs={}
    for name,(rc,data,errors,description) in CASES.items():
        src=ROOT/"w5/examples"/(name+".cj1")
        equal(src.read_bytes(),cj1.encode(EXAMPLES[name]()),"sealed example "+name)
        exe=out/name/name
        exe.parent.mkdir(parents=True,exist_ok=True)
        timings={}
        built=build(src,exe,keep_intermediates=True,metrics=timings)
        result={"input":{"source":src.name,"arguments":[]},"purpose":description,
                "expected":{"exitCode":rc,"stdoutHex":data.hex(),"stderrHex":"","handledErrors":errors},
                "observation":observe(exe,rc,data),"provenance":provenance(exe,src,built),"buildMeasurements":timings}
        if name=="F-modules":
            result["abi"]=module_calls(exe,built)
            reverse=exe.parent/"reversed"/name
            reverse.parent.mkdir(parents=True,exist_ok=True)
            changed=build(src,reverse,keep_intermediates=True,reverse_objects=True)
            result["reverseObjectOrder"]={"output":observe(reverse,rc,data),"objects":sorted(changed["objects"]),
                                          "artifactHash":changed["artifactHash"],"buildID":changed["buildID"]}
            equal(changed["mirHash"],built["mirHash"],"same machine input, reverse ld order")
            equal(changed["objectOrder"],built["objectOrder"][::-1],"reverse actual ld inputs")
            for obj in built["objects"]:
                if obj!="start.o":
                    equal(changed["objects"][obj],built["objects"][obj],"same compiled module "+obj)
            result["reverseObjectOrder"].update(originalOrder=built["objectOrder"],reversedOrder=changed["objectOrder"])
        if name=="J-errors":result["effects"]=packets(exe,[b"O\0",b"U\0",b"B\0"],rc)
        if name=="L-external":
            result["effects"]=packets(exe,[OUTPUT,b"W\0"],rc)
            result["hostConditions"]=external_faults(exe)
        result["status"]="Accepted"
        programs[name]=result
    # All accepted examples must belong to this exact implementation, including
    # the second link of F. Reading files again catches a producer changed mid-run.
    manifests=[out/name/(name+".manifest.json") for name in programs]
    manifests.append(out/"F-modules/reversed/F-modules.manifest.json")
    frozen=json.loads(manifests[0].read_bytes())["implementation"]
    for component,expected in frozen.items():
        equal(digest((ROOT/"w5"/component).read_bytes()),expected,"current implementation "+component)
    for path in manifests:
        equal(json.loads(path.read_bytes())["implementation"],frozen,"one implementation for all programs")
    return {"status":"Accepted","count":len(programs),"implementation":frozen,"programs":programs}

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",type=Path,default=ROOT/"w5/artifacts/programs")
    parser.add_argument("--report",type=Path,default=ROOT/"w5/tests/program-results.json")
    opt=parser.parse_args()
    result=run(opt.out)
    opt.report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"status":result["status"],"programs":result["count"]}))

