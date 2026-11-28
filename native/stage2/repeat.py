"""Compare two independently produced Stage 2 releases and their native unit receipts."""
import argparse
from pathlib import Path

from native.stage2.identity import compiler_release
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire


def compare(first, second, output):
    first,second=Path(first).resolve(),Path(second).resolve()
    check(not first.samefile(second),"InvalidConfiguration","independent cold build directories")
    a,b=[compiler_release(p/"aura-stage2") for p in (first,second)]
    x,y=[parse(bounded(p/"aura-stage2.manifest.json")) for p in (first,second)]
    check(x["sourceSnapshotID"]==y["sourceSnapshotID"] and x["producer"]==y["producer"] and
          a["generation"]==b["generation"]==2,"SnapshotMismatch","same Stage 1 and source")
    check(len(x["compilerUnits"])==len(y["compilerUnits"])>0,"MissingEvidence","whole units")
    diff=[]
    for u,v in zip(x["compilerUnits"],y["compilerUnits"],strict=True):
        i=u["unit"]
        check(v["unit"]==i,"SnapshotMismatch","same physical partition")
        left,right=[p/"objects"/f"{i:03d}" for p in (first,second)]
        check(not (left/"impl.o").samefile(right/"impl.o"),"MissingEvidence","distinct cold object files")
        for path,row in ((left,u),(right,v)):
            witness=parse(bounded(path/"process.json"))
            check(witness["returncode"]==0 and witness["producer"]==x["producer"] and
                  parse(bounded(path/"receipt.json"))==row and sha(bounded(path/"impl.o"))==row["object"] and
                  parse(bounded(path/"driver.json"))["reused"]==[],"MissingEvidence","native cold object "+str(i))
        keys=[k for k in sorted(u.keys()|v.keys()) if u.get(k)!=v.get(k)]
        if keys:
            diff.append({"unit":i,"component":u["component"],"fields":keys,"first":{k:u.get(k) for k in keys},
                         "second":{k:v.get(k) for k in keys}})
    elf_equal=(bounded(first/"aura-stage2")==bounded(second/"aura-stage2"))
    manifest_equal=(bounded(first/"aura-stage2.manifest.json")==bounded(second/"aura-stage2.manifest.json"))
    differences=[k for k in sorted(x.keys()|y.keys()) if x.get(k)!=y.get(k)]
    result={"format":"AURA.Stage2Repeat/1","status":"Accepted" if not diff and elf_equal and manifest_equal else "Rejected",
            "producer":x["producer"],"sourceSnapshotID":x["sourceSnapshotID"],"first":a,"second":b,
            "units":len(x["compilerUnits"]),"unitDifferences":diff,"ELFBytesIdentical":elf_equal,
            "manifestBytesIdentical":manifest_equal,"manifestFieldsDiffering":differences,
            "timings":[parse(bounded(p/"timing.json")) for p in (first,second)]}
    atomic(output,wire(result))
    print(result["status"],result["units"],"units","ELF",elf_equal,"manifest",manifest_equal,flush=True)
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("first",type=Path)
    p.add_argument("second",type=Path)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    raise SystemExit(0 if compare(args.first,args.second,args.output)["status"]=="Accepted" else 1)
