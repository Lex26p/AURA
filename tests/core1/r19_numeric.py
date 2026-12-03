"""Run the R19 bit oracle and both Q1 grouped-record clients on native ELF."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import resource
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_package import canonical
from r16_suite import ROOT,EVIDENCE,cli,load,sha


OUT=ROOT/"build/core1/r19"
EXAMPLES=ROOT/"examples/flow"
U64_MAX=(1<<64)-1


def observe(image,inputs,expected,limited=False):
    def budget():
        resource.setrlimit(resource.RLIMIT_AS,(32<<20,32<<20))
    data=struct.pack("<"+"Q"*len(inputs),*inputs)
    proc=subprocess.run([image],input=data,capture_output=True,timeout=10,preexec_fn=budget if limited else None)
    assert proc.returncode==0 and not proc.stderr,(image,inputs,proc.returncode,proc.stderr)
    result=[v for v, in struct.iter_unpack("<Q",proc.stdout)]
    assert result==expected,(image.name,inputs,result,expected)
    return {"input":inputs,"expected":expected,"actual":result,"addressSpaceLimit":(32<<20) if limited else None}


def floats(image):
    rows={}
    for width,base,one,half_ulp,ulp,inf,quiet,sign in (
            (32,0,0x3f800000,0x33800000,0x34000000,0x7f800000,0x7fc00000,0x80000000),
            (64,16,0x3ff0000000000000,0x3ca0000000000000,0x3cb0000000000000,
             0x7ff0000000000000,0x7ff8000000000000,1<<63)):
        def case(label,op,a,b,*expected):
            rows[f"{width}/{label}"]=observe(image,[base+op,a,b],list(expected))
        for label,op,a,b,expected in [
                ("half-ulp",0,one,half_ulp,one),("odd-half-ulp",0,one+1,half_ulp,one+2),
                ("one-ulp",0,one,ulp,one+1),("gradual",0,1,1,2),("difference",1,one,one,0),
                ("negative-zero",2,sign,one,sign),("positive-infinity",3,one,0,inf),
                ("negative-infinity",3,one,sign,inf|sign),("invalid-zero-div-zero",3,0,0,quiet),
                ("quiet-nan-payload",0,quiet+3,one,quiet),("nan-equal",4,quiet,one,0),
                ("nan-unequal",5,quiet,one,1),("nan-less",6,quiet,one,0),
                ("nan-less-equal",7,quiet,one,0),("nan-greater",8,quiet,one,0),
                ("nan-greater-equal",9,quiet,one,0),("signed-zero-equal",4,sign,0,1),
                ("ordered",6,one|sign,one,1)]:
            case(label,op,a,b,expected)
        case("nan-to-signed",12,quiet+1,0,0)
        case("infinity-to-unsigned",13,inf,0,0)
        case("signed-min",12,0xdf000000 if width==32 else 0xc3e0000000000000,0,1,1<<63)
        case("signed-overflow",12,0x5f000000 if width==32 else 0x43e0000000000000,0,0)
        case("unsigned-overflow",13,0x5f800000 if width==32 else 0x43f0000000000000,0,0)
        case("unsigned-high",13,0x5f000000 if width==32 else 0x43e0000000000000,0,1,1<<63)
        case("negative-fraction-to-unsigned",13,0xbf000000 if width==32 else 0xbfe0000000000000,0,1,0)
        case("negative-one-to-unsigned",13,one|sign,0,0)
        case("truncate",12,0x3fe00000 if width==32 else 0x3ffc000000000000,0,1,1)
        case("convert-unsigned-max",11,U64_MAX,0,0x5f800000 if width==32 else 0x43f0000000000000)
        case("convert-negative",14,1,0,one|sign)
    rows["widen"]=observe(image,[10,0x3fc00000,0],[0x3ff8000000000000])
    rows["narrow-tie"]=observe(image,[26,0x3ff0000010000000,0],[0x3f800000])
    return rows


def groups(image,fp):
    def wire(x): return struct.unpack("<Q",struct.pack("<d",x))[0] if fp else x
    rows={}
    for label,pairs,fail,expected in (
            ("group",[(2,5),(1,7),(2,3)],U64_MAX,[0,2,1,wire(7),2,wire(8)]),
            ("permuted",[(2,3),(2,5),(1,7)],U64_MAX,[0,2,1,wire(7),2,wire(8)]),
            ("empty",[],U64_MAX,[0,0]),
            ("refused-owner",[(2,5),(1,7)],1,[1,1,wire(7),1,2,wire(5)])):
        words=[len(pairs),fail]
        for key,val in pairs:
            words.extend([key,wire(val)])
        rows[label]=observe(image,words,expected,limited=fail!=U64_MAX)
    if fp:
        rows["fractional"]=observe(image,[2,U64_MAX,9,wire(0.25),9,wire(1.5)],[0,1,9,wire(1.75)])
    return rows


def qualify(case,existing):
    name={"fp":"scalar-numbers","q1-u64":"group-u64","q1-f64":"group-f64"}[case]
    source=EXAMPLES/(name+".cj1")
    image=OUT/case/"program"
    image.parent.mkdir(parents=True,exist_ok=True)
    if not existing:
        cli("build",source,"--output",image)
    manifest=load(Path(str(image)+".manifest.json"))
    verified=cli("verify",image,"--source",source,"--build-id",manifest["buildID"])
    assert sha(image)==verified["artifactHash"]
    observations=floats(image) if case=="fp" else groups(image,case=="q1-f64")
    extra={}
    if case=="fp":
        parts=Path(str(image)+".build")
        oir,mir=(load(parts/(k+".json")) for k in ("scalar-oir","scalar-mir"))
        assert set(oir["operations"])==set(mir["operations"])
        asm=(parts/"structured.s").read_text()
        native=subprocess.check_output(["objdump","-d",image],text=True)
        for op in ("addss","addsd","divss","divsd","mulss","mulsd","subss","subsd","ucomisd","stmxcsr","ldmxcsr"):
            assert op in asm and op in native,op
        model=load(source)
        model["project"]["requires"]=[v for v in model["project"]["requires"] if v["id"]!="scalar-fp"]
        del model["project"]["catalogs"]["scalar-fp"]
        with TemporaryDirectory() as t:
            bad=Path(t)/"bad.cj1"
            bad.write_bytes(canonical(model))
            failure=subprocess.run(["sh",ROOT/"aura","build",bad,"--output",Path(t)/"program"],capture_output=True)
            report=json.loads(failure.stdout)
            assert failure.returncode and report["status"]=="Rejected" and not (Path(t)/"program").exists(),report
        extra={"typedOccurrences":len(oir["operations"]),"missingCapability":report}
    return case,{"source":str(source.relative_to(ROOT)),"sourceHash":sha(source),"sourceFiles":manifest["sourceFiles"],
                 "profile":manifest["requires"],"buildID":manifest["buildID"],"elf":sha(image),
                 "verified":verified,"observed":observations,**extra}


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--existing",action="store_true")
    args=parser.parse_args()
    with ThreadPoolExecutor(max_workers=3) as pool:
        products=dict(pool.map(lambda c:qualify(c,args.existing),("fp","q1-u64","q1-f64")))
    (EVIDENCE/"r19-numeric.json").write_bytes(canonical({"status":"Accepted","products":products,"test":sha(Path(__file__))})+b"\n")
    print("Accepted scalar bit cases and grouped records",flush=True)
