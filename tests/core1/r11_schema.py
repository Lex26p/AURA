"""Verify the standalone Core1 schema against both forms of the physical-memory project."""
from copy import deepcopy
import json

from jsonschema import Draft202012Validator

from allocation_contracts import ROOT, load, sha


def main():
    schema_path = ROOT / "schemas/core1.json"
    schema = load(schema_path)
    Draft202012Validator.check_schema(schema)
    validate = Draft202012Validator(schema)
    folder = ROOT / "examples/physical-memory"
    model = load(folder / "project.cj1")
    resolved = deepcopy(model)
    resolved["modules"] = [load(folder / m["source"]) for m in model["modules"]]
    legacy = {s:load(ROOT / "examples" / s) for s in ("flow/search.cj1","hardening/wideSizes.cj1")}
    valid = {"project.cj1":model,"resolved physical memory":resolved,**legacy}
    for label, good in valid.items():
        error = next(validate.iter_errors(good),None)
        assert error is None,(label,list(error.absolute_path),error.message[:150])

    def rejected(label, bad):
        error = next(validate.iter_errors(bad),None)
        assert error is not None,label
        return list(error.absolute_path)

    failures = {}
    for label in ("feature-version","catalog-version","foreign-capability","module-path"):
        bad = deepcopy(model)
        if label == "feature-version":
            next(r for r in bad["project"]["requires"] if r["id"]=="structured-places")["version"] = 2
        elif label == "catalog-version":
            bad["project"]["catalogs"]["structured-places"] = 2
        elif label == "foreign-capability":
            bad["project"]["requires"].append({"id":"allocation","version":1})
        else:
            bad["modules"][0]["source"] = "../outside.cj1"
        failures[label] = rejected(label,bad)

    def with_body(body):
        bad = deepcopy(model)
        bad["modules"] = [{"id":"console","types":[],"functions":[
            {"id":"main","result":"U64","params":[],"locals":[],"body":body}]}]
        return bad

    for label, stmt in (
            ("put-index-missing",["put","s.free",0]),
            ("unknown-expression",["return",["special.allocate",2]]),
            ("non-place-vector",["return",["len",["read"]]]),
            ("missing-else",["if",True,[]]),
            ("invalid-payload",["return",["variant","Outcome",[],1]]),
            ("integer-too-wide",["return",1<<64])):
        failures[label] = rejected(label,with_body([stmt]))

    result = {"format":"AURA.Core1.StructuredSchemaAcceptance/1","status":"Accepted",
              "schema":sha(schema_path),"valid":list(valid),"resolvedModules":[m["id"] for m in resolved["modules"]],
              "refused":failures}
    (ROOT/"evidence/core1/r11-schema.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted: referenced and resolved physical-memory CJ1, two previous clients and ten schema refusals")


if __name__ == "__main__":
    main()
