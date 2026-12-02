"""Rebuild the eight historical controls and the three shipped R9 clients with the current runtime."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT,load,sha
from flow_contracts import run_matrix
from ownership_contracts import observe
from system_contract_tests import build,execute

OUT=ROOT/"build/core1/r10"
EVIDENCE=ROOT/"evidence/core1"


def historical(old,compiler,refresh):
    image=OUT/"compatibility"/old["id"]
    result=None
    link=Path(str(image)+".build/runtime-link.json")
    if refresh and image.exists() and (not link.is_file() or all(
            sha(next(p for p in (ROOT/"runtime"/name,ROOT/"native/core1-compiler"/name) if p.is_file()))==h
            for name,h in load(link)["sources"].items())):
        candidate=load(Path(str(image)+".manifest.json"))
        if candidate["artifactHash"]==sha(image):
            result=candidate
    if result is None:
        result=build(compiler,ROOT/old["source"],image)
        assert result.get("published"),result
    observed=execute(image)
    assert all(value==old[key] for key,value in observed.items()),(old["id"],observed)
    row={"id":old["id"],"source":old["source"],"elf":sha(image),"r9Elf":old["elf"],
         "buildID":result["buildID"],"observed":observed}
    print(old["id"],observed["exit"],flush=True)
    return row


def legacy_clients(compiler,refresh):
    dest=OUT/"compatibility"
    package=EVIDENCE/"r9-products.zip"
    assert sha(package)=="sha256:a318858b9331ed75f49cbde55127c7c9404c5b7baa31f39a13bc26e489be0867"
    search,owned,client=[dest/key for key in ("search","owned","client")]
    results={}
    for source,image in (("flow/search",search),("ownership/container",owned)):
        if refresh and image.exists():
            result=load(Path(str(image)+".manifest.json"))
            assert sha(image)==result["artifactHash"]
        else:
            result=build(compiler,ROOT/"examples"/(source+".cj1"),image)
            assert result.get("published"),result
        results[image.name]={"elf":sha(image),"buildID":result["buildID"]}
    results["search"]["runs"]=run_matrix(search)
    assert results["search"]["runs"]==load(EVIDENCE/"r9-a1.json")["runs"]
    count=1_048_579
    extended=bytearray(8+4*count)
    struct.pack_into("<II",extended,0,17,count)
    struct.pack_into("<I",extended,len(extended)-4,17)
    tail=subprocess.run([search],input=extended,capture_output=True,timeout=90)
    assert (tail.returncode,tail.stdout,tail.stderr)==(0,struct.pack("<III",1,count-1,17),b"")
    results["search"]["aboveR9Limit"]={"elements":count,"foundIndex":count-1,"stdout":tail.stdout.hex()}
    cases=load(EVIDENCE/"r9-a2.json")["cases"]
    for row in cases:
        values=lambda kind:[item["value"] for item in row["events"] if item["kind"]==kind]
        got=observe(owned,row["mode"],values("acquire"),values("drop"),row["stdoutWords"])
        assert json.loads(json.dumps(got))==row,got
    results["owned"]["modes"]=[row["mode"] for row in cases]
    with TemporaryDirectory() as tmp,ZipFile(package) as archive:
        tmp=Path(tmp)
        for filename in ("traits.aulib","inventory-v2.aulib","client.lock"):
            path=tmp/filename
            path.write_bytes(archive.read("packages/"+filename))
            if path.suffix==".aulib":
                subprocess.run(["sh",ROOT/"aura","package","install",path,"--store",tmp/"store"],capture_output=True,check=True)
        command=["sh",ROOT/"aura","build",ROOT/"examples/libraries/client.cj1","--compiler",compiler,
                 "--output",client,"--lock",tmp/"client.lock","--package-store",tmp/"store"]
        if refresh and client.exists():
            result=load(Path(str(client)+".manifest.json"))
            assert result["artifactHash"]==sha(client)
        else:
            result=json.loads(subprocess.check_output(command))
            assert result["published"]
        model=load(ROOT/"examples/libraries/client.cj1")
        for cap in ("target-sizes","resource-results"):
            model["project"]["requires"].append({"id":cap,"version":1})
            model["project"]["catalogs"][cap]=1
        different=tmp/"different-abi.cj1"
        different.write_text(json.dumps(model))
        denied=[*command]
        denied[3]=different
        before=sha(Path(str(client)+".manifest.json"))
        proc=subprocess.run(denied,capture_output=True,timeout=60)
        refusal=json.loads(proc.stdout)
        assert proc.returncode==1 and not refusal["published"] and refusal["diagnostics"][0]["code"]=="PackageProfileMismatch",refusal
        assert sha(Path(str(client)+".manifest.json"))==before and sha(client)==result["artifactHash"]
    tests=load(EVIDENCE/"r9-a3.json")["observations"]["v2"]
    for row in tests:
        values=[row["target"],len(row["input"]),*row["input"]]
        proc=subprocess.run([client],input=struct.pack("<"+"I"*len(values),*values),capture_output=True,timeout=20)
        assert (proc.returncode,proc.stdout.hex(),proc.stderr.hex())==(row["exit"],row["stdout"],row["stderr"])
    results["client"]={"elf":sha(client),"buildID":result["buildID"],"observations":tests,
                       "incompatibleOwnershipABI":refusal["diagnostics"][0]}
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r9/compiler/core1c")
    parser.add_argument("--part",choices=("historical","r9","all"),default="all")
    parser.add_argument("--refresh",action="store_true",help="reuse R9 images and rebuild legacy controls with changed runtime sources")
    args=parser.parse_args()
    (OUT/"compatibility").mkdir(parents=True,exist_ok=True)
    if args.part!="r9":
        old=load(EVIDENCE/"r9-compatibility.json")["cases"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            rows=list(pool.map(lambda row:historical(row,args.compiler,args.refresh),old))
        output=EVIDENCE/"r10-history.json"
        output.write_text(json.dumps({"status":"Accepted","compiler":sha(args.compiler),"cases":rows},indent=2,sort_keys=True)+"\n")
    if args.part!="historical":
        result=legacy_clients(args.compiler,args.refresh)
        (EVIDENCE/"r10-r9-clients.json").write_text(json.dumps({"status":"Accepted","clients":result},indent=2,sort_keys=True)+"\n")
    print("Accepted",args.part)


if __name__=="__main__":
    main()
