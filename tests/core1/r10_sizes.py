"""Run the R9 search algorithm with target-size indices and check the wide native ABI."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import resource
import struct
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/"build/core1/r10/size"
SRC=ROOT/"examples/hardening"


def load(path):
    return json.loads(path.read_bytes())


def sha(path):
    return "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()


def run_build(src,image,compiler=None,refusal=None):
    args=["sh",ROOT/"aura","build",src,"--output",image]
    if compiler is not None: args+=["--compiler",compiler]
    proc=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=600)
    verdict=json.loads(proc.stdout)
    if refusal is None:
        assert proc.returncode==0 and verdict["published"] and verdict["status"]=="Accepted",verdict
    else:
        assert proc.returncode==1 and not verdict["published"] and verdict["diagnostics"][0]["code"]==refusal,verdict
    return verdict


def run(image,data,status,expected,limited=False):
    def limit_memory():
        resource.setrlimit(resource.RLIMIT_AS,(8<<20,8<<20))
    proc=subprocess.run([image],input=data,capture_output=True,timeout=90,preexec_fn=limit_memory if limited else None)
    assert (proc.returncode,proc.stdout,proc.stderr)==(status,expected,b""),(proc.returncode,proc.stdout,proc.stderr)


def packed_search(elements,index,limit):
    data=bytearray(12+4*elements)
    struct.pack_into("<IQ",data,0,17,limit)
    if index is not None: struct.pack_into("<I",data,12+4*index,17)
    return data


def large_search(image):
    rows=[]
    for label,n,index,limit,tag in (("empty",0,None,0,2),("old-limit",1048576,0,1048576,1),
            ("middle",1048577,524288,1048577,1),("end",3145729,3145728,3145729,1),
            ("missing",1048578,None,1048578,2),("bounds",2,None,1<<32,3)):
        data=packed_search(n,index,limit)
        expected=struct.pack("<IQI",tag,index or 0,17 if index is not None else 0)
        run(image,data,0,expected)
        rows.append({"case":label,"elements":n,"limit":limit,"index":index,"exit":0,"stdout":expected.hex()})
    # Exercise short reads at unaligned byte boundaries across the header and first element.
    sample=packed_search(1,0,1)
    with subprocess.Popen([image],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
        for offset in range(0,len(sample),3):
            p.stdin.write(sample[offset:offset+3])
            p.stdin.flush()
            time.sleep(.01)
        p.stdin.close()
        p.stdin=None
        out,err=p.communicate(timeout=10)
        assert (p.returncode,out,err)==(0,struct.pack("<IQI",1,0,17),b"")
    run(image,b"\x00"*11,64,b"")
    run(image,b"\x00"*8,64,b"")
    run(image,packed_search(3145729,None,0),71,b"",limited=True)
    return rows


def wide_arithmetic(image):
    rows=[]
    # This ELF reads and echoes the common target field before asking for the wide limit.
    # The entire wide header must be validated before the first output occurs.
    run(image,struct.pack("<II",13,9),64,b"")
    for n in (0,7,(1<<32)-1,1<<32,(1<<60)+3,1<<62,(1<<64)-1):
        x=n*4
        expected=b""
        if n==(1<<64)-1:
            status=13
        elif x>=(1<<64):
            status=11
        else:
            total=x+3
            expected=struct.pack("<QQ",x,total)
            status=12 if total>0xffffffff else 0
            if status==0: expected+=struct.pack("<IQ",total,(1<<64)-1)
        expected=struct.pack("<I",17)+expected
        run(image,struct.pack("<IQ",17,n),status,expected)
        rows.append({"input":str(n),"exit":status,"stdout":expected.hex()})
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path)
    parser.add_argument("--reuse",action="store_true")
    args=parser.parse_args()
    OUT.mkdir(exist_ok=True,parents=True)
    artifacts={}
    for name in ("wideSearch","wideSizes"):
        image=OUT/name
        if not args.reuse:
            run_build(SRC/(name+".cj1"),image,args.compiler)
        manifest=load(Path(str(image)+".manifest.json"))
        intermediates=Path(str(image)+".build")
        assert all(sha(intermediates/k)==v for k,v in manifest["intermediates"].items())
        assert load(intermediates/"resolved.cj1")==load(SRC/(name+".cj1"))
        plan=load(intermediates/"semantic-plan.json")
        assert plan["types"]["USize"]["words"]==plan["types"]["U64"]["words"]==2
        assert plan["types"]["USize"]["typeID"]!=plan["types"]["U64"]["typeID"]
        if name=="wideSearch":
            graph=load(intermediates/"runtime-link.json")["functions"]
            lookup,=[f for f in plan["functions"] if f["definition"]=="search.find"]
            assert graph[lookup["id"]]["oirBackedges"] and lookup["params"][2]["type"]=="USize"
        assert sha(image)==manifest["artifactHash"]
        artifacts[name]={"elf":sha(image),"buildID":manifest["buildID"],"producer":manifest["compiler"],
                         "intermediates":manifest["intermediates"],"source":sha(SRC/(name+".cj1"))}
        if name=="wideSizes":
            oir=load(intermediates/"module.oir")
            mir=load(intermediates/"module.mir")
            bindings=load(intermediates/"runtime-link.json")["validation"]["runtimeBindings"]
            checked_oir={op["callee"][-1] for f in oir["functions"] for b in f["blocks"] for op in b["operations"]
                         if op["opcode"]=="call" and op["callee"][1]=="R9FlowPlatform"}
            called={ins["operands"][0] for f in mir["functions"] for b in f["blocks"] for ins in b["instructions"]
                    if ins["mnemonic"]=="call"}
            actual={bindings[s] for s in called if s in bindings}
            support={"wideLow":"aura_r10_arith_low","wideHigh":"aura_r10_arith_high",
                     "wideOverflow":"aura_r10_arith_overflow","wideCompare":"aura_r10_compare"}
            assert support.keys()<=checked_oir and set(support.values())<=actual,(checked_oir,actual)
            artifacts[name]["checkedWideCalls"]=support
    positive=large_search(OUT/"wideSearch")
    numeric=wide_arithmetic(OUT/"wideSizes")
    original=load(SRC/"wideSizes.cj1")
    negative={}
    with tempfile.TemporaryDirectory() as tmp:
        image=OUT/"wideSizes"
        manifest_path=Path(str(image)+".manifest.json"); before=sha(manifest_path)
        for name,code in (("invalidWiden","InvalidSizeConversion"),("sizeVersion","UnknownCapability"),
                          ("oversizedLiteral","IntegerRange"),("wideToSmall","InvalidLiteral"),
                          ("twoInputFormats","IncompatibleInputFrame")):
            m=copy.deepcopy(original)
            if name=="sizeVersion":
                next(k for k in m["project"]["requires"] if k["id"]=="target-sizes")["version"]=2
            elif name=="twoInputFormats":
                m["modules"][0]["functions"][0]["blocks"][0]["ops"].append({"op":"input.limit","id":"legacy"})
            elif name=="invalidWiden":
                convert=next(b for b in m["modules"][0]["functions"][0]["blocks"] if b["id"]=="convert")
                convert["ops"][0]["type"]="U32"
            else:
                literal=next(op for op in m["modules"][0]["functions"][0]["blocks"][0]["ops"] if op["op"]=="const")
                literal["value"]=1<<64 if name=="oversizedLiteral" else 1<<32
                if name=="wideToSmall": literal["type"]="U32"
            src=Path(tmp)/"candidate.cj1"; src.write_text(json.dumps(m))
            result=run_build(src,image,args.compiler,code)
            assert sha(manifest_path)==before and sha(image)==artifacts["wideSizes"]["elf"]
            negative[name]={"code":code,"stage":result["stage"],"published":result["published"]}
    report={"status":"Accepted","format":"AURA.Core1.SizeAcceptance/1","products":artifacts,
            "search":positive,"wideArithmetic":numeric,"abi":"low/high U32 lanes, unsigned little endian",
            "shortReads":"Accepted","truncatedFrames":[64,64],"transportOutOfMemory":71,"negative":negative}
    (ROOT/"evidence/core1/r10-sizes.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(positive),"search cases,",len(numeric),"width cases,",len(negative),"compiler refusals")


if __name__=="__main__":
    main()
