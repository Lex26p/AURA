"""Complete a Stage 0 build from checked native-attempt receipts and Python Bootstrap."""
import argparse
from functools import partial
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.driver.toolchain import component_versions
from native.frontend.config import binding
from native.stage1 import build
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire

W5_UNIT=build.build_unit


def base_inputs():
    return {"bootstrap":build.attest(),"toolchain":build.toolchain(),"components":component_versions(),
            "W5":build.driver.implementation(),"sourceBuilder":sha(bounded(build.HERE/"build.py")),
            "projectLoader":sha(bounded(build.HERE/"project.py"))}


def reference(stage,native,bootstrap,producers):
    def execute(*args):
        result=bootstrap(*args)
        producers[stage]={"implementation":"bootstrap","selection":"explicit-reserve"}
        return result
    return execute


def unit(job, *, previous, base_id):
    group,pid,owner,raw,exports,imports,index,out,current=job
    source=previous/"objects"/f"{index:03d}"
    try:
        old=bounded(source/"receipt.json")
    except FileNotFoundError:
        with binding(build,"native_or_bootstrap",reference):
            return W5_UNIT(job)
    row=parse(old)
    data=bounded(source/"impl.o")
    check(row["stage0"]==base_id and row["source"]==sha(raw) and row["object"]==sha(data)
          and (row["component"],row["project"],row["unit"],row["exports"],row["imports"])==
              (group,pid,index,exports,imports),"BuildIdentity","prior Stage 0 unit "+str(index))
    # Preserve the original producer key and its exact W5/stage receipts.
    destination=out/"objects"/f"{index:03d}"
    destination.mkdir(parents=True,exist_ok=True)
    atomic(destination/"impl.o",data)
    atomic(destination/"receipt.json",old)
    return row


def run(out,previous,jobs):
    check(out!=previous and jobs>0,"InvalidConfiguration","separate reserve output and positive workers")
    inputs=base_inputs()
    source_id=sha(wire(inputs))
    mode={"baseStage0BuildID":source_id,"mode":"explicit-reserve","implementation":sha(bounded(__file__))}
    seals={**inputs["bootstrap"],"reserve":mode}
    with binding(build,"attest",lambda:seals), binding(build,"build_unit",partial(unit,previous=previous,base_id=source_id)):
        return build.compile_all(out,jobs)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--jobs",type=int,default=4)
    args=parser.parse_args()
    run(args.output.resolve(),args.previous.resolve(),args.jobs)
