"""Rebuild a released reserve compiler using its exact per-unit Stage 0 selections."""
import argparse
from functools import lru_cache, partial
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.frontend.config import binding
from native.stage1 import build, identity, link, reserve
from w5.support import bounded, check, parse, sha, wire


@lru_cache(maxsize=1)
def input_manifest(path,seal):
    raw=bounded(path)
    check(sha(raw)==seal,"BuildIdentity","published compiler receipt changed")
    return parse(raw)


def reproduce(job,*,receipt,seal,original_id):
    expected=input_manifest(receipt,seal)["compilerUnits"][job[-3]]
    if expected["stage0"]==original_id:
        row=reserve.W5_UNIT((*job[:-1],original_id))
    else:
        check(expected["stage0"]==job[-1],"BuildIdentity","unregistered unit producer")
        with binding(build,"native_or_bootstrap",reserve.reference):
            row=reserve.W5_UNIT(job)
    measured={k:v for k,v in row.items() if k not in ("peakKiB","elapsedMs")}
    check(measured==expected,"BuildIdentity","source, producers, IR or object differ for unit "+str(job[-3]))
    return row


def replay(receipt,out,jobs,unit=None):
    seal=sha(bounded(receipt))
    accepted=input_manifest(receipt,seal)
    check(accepted["format"]=="AURA.BuildManifest/1" and identity.validation_id(accepted)==accepted["validationID"]
          and identity.stage1_build_id(accepted)==accepted["buildID"]
          and sha(wire(accepted["stage0Inputs"]))==accepted["stage0BuildID"]
          and accepted["platformInputs"]==identity.platform_inputs(),"BuildIdentity","published reserve receipt")
    original=reserve.base_inputs()
    original_id=sha(wire(original))
    current=accepted["stage0Inputs"]
    policy={"baseStage0BuildID":original_id,"mode":"explicit-reserve",
            "implementation":sha(bounded(Path(reserve.__file__)))}
    seals={**original["bootstrap"],"reserve":policy}
    check(current=={**original,"bootstrap":seals},"BuildIdentity","installed Stage 0 reserve producers")
    check(jobs>0 and out!=receipt.parent,"InvalidConfiguration","separate build directory and positive workers")
    out.mkdir(parents=True,exist_ok=True)
    worker=partial(reproduce,receipt=receipt,seal=seal,original_id=original_id)
    if unit is not None:
        projects,root,_=build.load()
        inputs=build.tasks(projects,root)
        check(0<=unit<len(inputs),"InvalidConfiguration","unit number")
        return worker((*inputs[unit],unit,out,accepted["stage0BuildID"]))
    with binding(build,"attest",lambda:seals), binding(build,"build_unit",worker):
        build.compile_all(out,jobs)
    result=link.link(out)
    check(all(result[k]==accepted[k] for k in ("stage0BuildID","buildID","artifactHash","validationID")),
          "BuildIdentity","reconstructed compiler release")
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    source=parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--compiler",type=Path,help="published ELF with adjacent build manifest")
    source.add_argument("--manifest",type=Path,help="published reserve build manifest alone")
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--jobs",type=int,default=4)
    parser.add_argument("--unit",type=int,help="reproduce only this numbered object")
    args=parser.parse_args()
    if args.compiler:
        exe=args.compiler.resolve()
        identity.compiler_release(exe)
        receipt=exe.with_name(exe.name+".manifest.json")
    else:
        receipt=args.manifest.resolve()
    replay(receipt,args.output.resolve(),args.jobs,args.unit)
