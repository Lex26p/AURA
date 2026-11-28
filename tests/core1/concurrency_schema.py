"""Exercise the R6 opt-in CJ1 grammar with a Draft 2020-12 validator."""
from copy import deepcopy
import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator


ROOT=Path(__file__).resolve().parents[2]


def schema_tests():
    schema=json.loads((ROOT/"schemas/core1.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    paths=[*sorted((ROOT/"examples/concurrency").glob("*.cj1")),
           *sorted((ROOT/"fixtures/core1/r6").glob("*.cj1"))]
    assert paths
    results={}
    for path in paths:
        source=json.loads(path.read_bytes())
        errors=list(validator.iter_errors(source))
        assert not errors,(path.name,[(list(e.path),e.message[:120]) for e in errors])
        results[path.name]=True
    example=json.loads((ROOT/"examples/concurrency/resume.cj1").read_bytes())
    def change_contract(**changes):
        sample=deepcopy(example)
        fn=next(f for m in sample["modules"] for f in m["functions"] if "task" in f)
        fn["task"].update(changes)
        return sample
    def invalid(label,model):
        assert not validator.is_valid(model),label
        results[label]=True
    invalid("unknown task field",change_contract(layout=13))
    invalid("channel capture requires element",change_contract(capture="channel"))
    for capability in ("allocation","slices","tasks","async"):
        sample=deepcopy(example)
        project=sample["project"]
        project["requires"]=[r for r in project["requires"] if r["id"]!=capability]
        project["catalogs"].pop(capability,None)
        invalid("missing "+capability,sample)
    sample=deepcopy(example)
    sample["project"]["catalogs"].pop("async")
    invalid("missing catalog",sample)
    sample=json.loads((ROOT/"examples/concurrency/fifo.cj1").read_bytes())
    sample["project"]["requires"]=[r for r in sample["project"]["requires"] if r["id"]!="channels"]
    sample["project"]["catalogs"].pop("channels")
    invalid("channel operation without capability",sample)
    return results


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    results=schema_tests()
    if args.report:
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(results,indent=2,sort_keys=True)+"\n")
    print(json.dumps(results,sort_keys=True))
