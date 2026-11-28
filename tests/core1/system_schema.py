"""Independent Draft 2020-12 checks for the public R7 source grammar."""
from copy import deepcopy
import json
from pathlib import Path
import argparse
from jsonschema import Draft202012Validator

ROOT=Path(__file__).resolve().parents[2]


def schema_tests():
    schema=json.loads((ROOT/"schemas/core1.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    examples={}
    for directory in ("examples/system","fixtures/core1/r7"):
        for path in sorted((ROOT/directory).glob("*.cj1")):
            examples[path.stem]=json.loads(path.read_bytes())
    checks={}
    for name,model in examples.items():
        first=next(validator.iter_errors(model),None)
        if first:
            raise ValueError(f"{name}: {list(first.path)}: {first.message[:180]}")
        checks[name]=True
    def reject(name,model):
        if validator.is_valid(model):
            raise ValueError(name+": admitted malformed document")
        checks[name]=True
    for cap,key in (("raw-pointers","rawPointer"),("syscalls-linux-x64","linuxFile"),("mmio","deviceMMIO"),
                    ("dma","dmaLease"),("interrupts","interruptEvent"),("abi-c","foreignABI")):
        model=deepcopy(examples[key])
        p=model["project"]
        p["requires"]=[r for r in p["requires"] if r["id"]!=cap]
        del p["catalogs"][cap]
        reject("missing "+cap,model)
    m=deepcopy(examples["rawPointer"])
    del m["modules"][0]["functions"][0]["ops"][0]["effects"]
    reject("missing unsafe contract",m)
    m=deepcopy(examples["rawPointer"])
    op=next(op for op in m["modules"][0]["functions"][0]["ops"][0]["ops"] if op["op"]=="mem.local")
    del op["initial"]
    reject("incomplete local initializer",m)
    m=deepcopy(examples["rawPointer"])
    m["modules"][0]["functions"][0]["ops"][0]["trusted"]=True
    reject("unknown unsafe field",m)
    m=deepcopy(examples["rawPointer"])
    m["project"]["requires"]=[{"id":"closed-sums","version":1}]
    m["project"]["catalogs"]={"types":1,"operations":1,"results":1}
    reject("R2 cannot silently adopt unsafe operations",m)
    return checks


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    result=schema_tests()
    raw=json.dumps(result,sort_keys=True,indent=2)+"\n"
    if args.report: args.report.write_text(raw)
    print(raw,end="")
