"""Count native resource acquisitions/completions outside the container process."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT, sha, load
from system_contract_tests import build

OUT=ROOT/"build/core1/r9"
SOURCE=ROOT/"examples/ownership/container.cj1"


def observe(image, mode, expected_values, expected_drops, expected_words):
    child=subprocess.run([image],input=struct.pack("<II",mode,0),capture_output=True,timeout=20)
    if child.returncode or len(child.stderr)%16 or len(child.stdout)%4:
        raise AssertionError((mode,child.returncode,child.stdout.hex(),child.stderr.hex()))
    values=[n for n, in struct.iter_unpack("<I",child.stdout)]
    live={}
    acquired={}
    closed=Counter()
    log=[]
    for kind,identity,provider,value in struct.iter_unpack("<4I",child.stderr):
        assert identity!=0 and provider!=0 and kind in (1,2)
        if kind==1:
            assert identity not in acquired,("reused identity",identity)
            live[identity]=acquired[identity]=(provider,value)
        else:
            assert live.pop(identity)==(provider,value),("foreign or stale release",identity)
            closed[identity]+=1
        log.append({"kind":"acquire" if kind==1 else "drop","id":identity,"provider":provider,"value":value})
    assert not live and closed==Counter({i:1 for i in acquired}),log
    assert [v for _,v in acquired.values()]==expected_values,log
    provider_for = {value:provider for provider,value in acquired.values()}
    for value in expected_values:
        assert provider_for[value]==(2 if value in (22,44) else 1),provider_for
    if mode==1:
        retained, = [identity for identity,info in acquired.items() if info==(1,33)]
        expected_words = [*expected_words[:3],retained,*expected_words[4:]]
    assert values==expected_words,(mode,values)
    drops=[item["value"] for item in log if item["kind"]=="drop"]
    assert drops==expected_drops,(mode,drops)
    return {"mode":mode,"exit":child.returncode,"stdoutWords":values,"events":log,"remainingOwners":len(live),
            "completionCounts":dict(sorted(closed.items()))}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reuse",action="store_true")
    args=p.parse_args()
    out=OUT/"a2"
    out.mkdir(exist_ok=True,parents=True)
    image=out/"owned"
    if not args.reuse:
        v=build(OUT/"compiler/core1c",SOURCE,image)
        assert v["status"]=="Accepted" and v["published"],v
    manifest=load(Path(str(image)+".manifest.json"))
    ir=Path(str(image)+".build")
    assert sha(image)==manifest["artifactHash"]
    assert load(ir/"resolved.cj1")==load(SOURCE)
    assert all(sha(ir/name)==value for name,value in manifest["intermediates"].items())
    rows=[observe(image,1,[11,22,33],[22,11,33],[2,33,1,3,22,11,1,0]),
          observe(image,2,[11,22,33,44,77],[22,11,33,44,77],[2,33,44,77]),
          observe(image,3,[55],[55],[55])]
    result={"format":"AURA.Core1.OwnershipAcceptance/1","status":"Accepted","elf":sha(image),
            "buildID":manifest["buildID"],"source":sha(SOURCE),"cases":rows,
            "countedBy":"independent reader of provider events after native process exit"}
    (ROOT/"evidence/core1/r9-a2.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("Accepted: two failure paths, independent per-resource counts",sha(image))


if __name__=="__main__":
    main()
