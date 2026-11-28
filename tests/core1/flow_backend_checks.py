"""Mutate copies of physical R9 IR and run the same graph gate used before the linker."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import bootstrap  # install the versioned W5 module path
from flow_link import verify_graph
from frontend import Diagnostic
from publication import canonical, file_hash


def run(product,output):
    ir=Path(str(product)+".build")
    manifest=json.loads(Path(str(product)+".manifest.json").read_bytes())
    plan=json.loads((ir/"semantic-plan.json").read_bytes())
    for key in ("module.oir","module.mir","semantic-plan.json"):
        assert file_hash(ir/key)==manifest["intermediates"][key]
    accepted=verify_graph(plan,ir)
    target=next(fn for fn in plan["functions"] if fn["id"].startswith("search.find@"))
    key=target["id"]
    changes={}
    with TemporaryDirectory() as dirname:
        temp=Path(dirname)
        for kind in ("wrong-loop-edge","wrong-witness-call"):
            physical=json.loads((ir/"module.oir").read_bytes())
            machine=json.loads((ir/"module.mir").read_bytes())
            mir_fn=next(f for f in machine["functions"] if f["symbol"]==accepted[key]["symbol"])
            if kind=="wrong-loop-edge":
                oir_fn=next(f for f in physical["functions"] if f["id"]==mir_fn["id"])
                labels={b["id"]:"source"+str(i) for i,b in enumerate(target["blocks"])}
                oir_fn["cfg"]["successors"][labels["step"]]=[labels["miss"]]
            else:
                witness,=accepted[key]["calls"]
                call=next(ins for b in mir_fn["blocks"] for ins in b["instructions"]
                          if ins["mnemonic"]=="call" and ins["operands"]==[witness])
                call["operands"]=[accepted[plan["entry"]]["symbol"]]
            (temp/"module.oir").write_bytes(canonical(physical))
            (temp/"module.mir").write_bytes(canonical(machine))
            try:
                verify_graph(plan,temp)
            except Diagnostic as error:
                assert (error.code,error.stage,error.last_accepted)==("FlowBackendMismatch","backend","sir")
                assert error.detail["function"]==key
                changes[kind]={"code":error.code,"stage":error.stage,"lastAccepted":error.last_accepted,
                               "reason":error.detail["reason"]}
            else:
                raise AssertionError("altered physical graph accepted: "+kind)
    assert file_hash(product)==manifest["artifactHash"]
    report={"format":"AURA.Core1.FlowBackendChecks/1","status":"Accepted","elf":file_hash(product),
            "buildID":manifest["buildID"],"function":key,"negative":changes}
    output.parent.mkdir(exist_ok=True,parents=True)
    output.write_bytes(canonical(report))
    print(json.dumps(report,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("product",type=Path)
    p.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r9-backend-checks.json")
    a=p.parse_args()
    run(a.product.absolute(),a.report)
