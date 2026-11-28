"""Validate the R9 public CJ1 grammar and retain the existing Core1 schema routing."""
from copy import deepcopy
import json
from pathlib import Path
from jsonschema import Draft202012Validator

ROOT=Path(__file__).resolve().parents[2]


def read(name):
    return json.loads((ROOT/name).read_bytes())


def main():
    schema=read("schemas/core1.json")
    Draft202012Validator.check_schema(schema)
    v=Draft202012Validator(schema)
    positive=["examples/flow/search.cj1","examples/lookup.cj1","examples/generics.cj1",
              "examples/slices.cj1","examples/allocation/buffer.cj1","examples/concurrency/resume.cj1",
              "examples/system/integrated.cj1","examples/ownership/container.cj1",
              "examples/libraries/traits.cj1","examples/libraries/inventory.cj1",
              "examples/libraries/inventory-v2.cj1","examples/libraries/client.cj1"]
    for name in positive:
        v.validate(read(name))
    source=read(positive[0])
    bad={}
    m=deepcopy(source); m["project"]["requires"]=[r for r in m["project"]["requires"] if r["id"]!="data-flow"]
    bad["missing feature"]=m
    m=deepcopy(source); del m["project"]["catalogs"]["data-flow"]
    bad["missing catalog"]=m
    m=deepcopy(source); m["modules"][0]["functions"][0]["blocks"][0]["term"]={"op":"jump","to":{"block":"exit"}}
    bad["missing block arguments"]=m
    m=deepcopy(source); m["modules"][0]["functions"][0]["blocks"][0]["ops"].append({"id":"extra","op":"unknown"})
    bad["unknown expression"]=m
    for name,m in bad.items():
        if v.is_valid(m):
            raise AssertionError(name)
    report={"status":"Accepted","positive":positive,"rejected":sorted(bad)}
    (ROOT/"evidence/core1/r9-schema.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(len(positive),"valid programs and",len(bad),"invalid programs checked")


if __name__=="__main__":
    main()
