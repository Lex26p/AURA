"""Check versioned R10 forms against the published schema and the public profile reader."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from jsonschema import Draft202012Validator

ROOT=Path(__file__).resolve().parents[2]


def main():
    schema=json.loads((ROOT/"schemas/core1.json").read_bytes())
    Draft202012Validator.check_schema(schema)
    validator=Draft202012Validator(schema)
    sources=sorted((ROOT/"examples/hardening").glob("*.cj1"))
    sources += [ROOT/"examples/flow/search.cj1",ROOT/"examples/ownership/container.cj1",
                ROOT/"examples/system/integrated.cj1",ROOT/"examples/libraries/client.cj1"]
    for source in sources:
        first=next(validator.iter_errors(json.loads(source.read_bytes())),None)
        if first:
            raise AssertionError((source.name,list(first.absolute_path),first.message[:220]))
    model=json.loads((ROOT/"examples/hardening/wideSizes.cj1").read_bytes())
    refused={}
    with TemporaryDirectory() as work:
        for label in ("feature-version","catalog-version","without-wide-profile"):
            bad=deepcopy(model)
            project=bad["project"]
            if label=="feature-version":
                next(cap for cap in project["requires"] if cap["id"]=="target-sizes")["version"]=2
            elif label=="catalog-version":
                project["catalogs"]["target-sizes"]=2
            else:
                project["requires"]=[cap for cap in project["requires"] if cap["id"]!="target-sizes"]
                del project["catalogs"]["target-sizes"]
            assert not validator.is_valid(bad),label
            src=Path(work)/"input.cj1"
            image=Path(work)/"output"
            src.write_text(json.dumps(bad))
            child=subprocess.run(["sh",ROOT/"aura","build",src,"--output",image],capture_output=True,timeout=60)
            res=json.loads(child.stdout)
            assert child.returncode==1 and not child.stderr and not res["published"] and not image.exists(),res
            refused[label]=res["diagnostics"][0]["code"]
    assert refused["feature-version"]=="UnknownCapability" and refused["catalog-version"]=="CatalogVersionMismatch",refused
    result={"status":"Accepted","valid":[str(p.relative_to(ROOT)) for p in sources],"rejected":refused}
    (ROOT/"evidence/core1/r10-schema.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(result)


if __name__=="__main__":
    main()
