"""Build and measure one O3 client through the shipping compiler in a fresh output."""
import argparse
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from zipfile import ZipFile

from r16_suite import EVIDENCE, ROOT, load, sha

sys.path.insert(0,str(ROOT/"research/optimization/o2"))
from bench import group_root, measure

BASE = "ad0f1fa8a56184c60fd3b579e961174a56a8d868"
OUT = ROOT/"build/core1/o3"
REPORT = ROOT/"evidence/optimization"
SOURCES = {"q1":"group-u64","probe":"encode-probe"}


def write(path, data):
    path.write_bytes(json.dumps(data,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()+b"\n")


def build(group,version,case,trial):
    source = ROOT/"examples/flow"/(SOURCES[case]+".cj1")
    result = OUT/version/case
    result.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(prefix="aura-o3-") as tmp:
        image = Path(tmp)/"program"
        reply,timing = measure(group,["sh",str(ROOT/"aura"),"build",str(source),"--output",str(image)],None,None)
        ir = Path(str(image)+".build")
        manifest = Path(str(image)+".manifest.json")
        pin = load(manifest)
        assert reply["buildID"]==pin["buildID"] and reply["artifactHash"]==sha(image)
        receipt,gate = measure(group,["sh",str(ROOT/"aura"),"verify",str(image),"--source",str(source),
                                      "--build-id",pin["buildID"]],None,None)
        assert receipt["artifactHash"]==pin["artifactHash"] and not receipt["diagnostics"]
        # Exercise the actual native verifier on this revision, outside the timed build.
        sys.path.insert(0,str(ROOT/"native/core1-compiler"))
        import cli
        import bootstrap
        from consistency_native import verify
        plan,sir = (load(ir/n) for n in ("semantic-plan.json","sir.json"))
        native=[]
        for _ in range(3):
            start=perf_counter_ns()
            checked=verify(ir,plan,sir,image)
            native.append(perf_counter_ns()-start)
        if version=="base" and case=="q1":
            with ZipFile(EVIDENCE/"r19-q1-u64-products.zip") as archive:
                assert image.read_bytes()==archive.read("q1-u64/program")
                for name in ("structured.s","structured.o","semantic-plan.json","sir.json"):
                    assert (ir/name).read_bytes()==archive.read("q1-u64/program.build/"+name)
        dst=result/"program"
        if dst.exists():
            assert sha(dst)==sha(image) and load(result/"program.manifest.json")==pin
        else:
            shutil.copy2(image,dst)
            shutil.copyfile(manifest,result/"program.manifest.json")
            shutil.copytree(ir,result/"program.build")
        record={"producer":version,"case":case,"trial":trial,"build":timing,"verify":gate,
                "nativeVerifyNs":native,"nativeSummary":checked,"receipt":receipt,"source":pin["sourceFiles"],
                "buildID":pin["buildID"],"elf":pin["artifactHash"]}
        write(result/("trial-"+trial+".json"),record)
        print(version,case,trial,f"{timing['wallNs']/1e9:.3f}s",record["elf"],flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version",choices=("base","candidate"))
    parser.add_argument("trial")
    parser.add_argument("cases",choices=tuple(SOURCES),nargs="+")
    args=parser.parse_args()
    if not args.trial.isalnum():
        parser.error("trial must be one alphanumeric label")
    group=group_root()
    for case in args.cases:
        build(group,args.version,case,args.trial)
