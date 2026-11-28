"""Compare representative Core0 and R2–R7 artifacts with the verified R7 release."""
import argparse
import json
from pathlib import Path

from allocation_contracts import ROOT, load, sha
from system_contract_tests import HISTORICAL, build, execute

OUT = ROOT/"build/core1/r9"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, default=OUT/"compiler/core1c")
    p.add_argument("--report", type=Path, default=ROOT/"evidence/core1/r9-compatibility.json")
    args = p.parse_args()
    reference = load(ROOT/"evidence/core1/r7-contracts.json")
    cases = [*reference["historical"], next(r for r in reference["cases"] if r["id"]=="integrated")]
    target = OUT/"historical"
    target.mkdir(parents=True,exist_ok=True)
    rows = []
    for old in cases:
        name = old["id"]
        image = target/name
        result = build(args.compiler,ROOT/old["source"],image)
        if not result.get("published"):
            raise ValueError((name,result))
        observed = execute(image)
        same = (sha(image)==old["elf"] and all(old[k]==v for k,v in observed.items()))
        rows.append({"id":name,"source":old["source"],"elf":sha(image),"baselineELF":old["elf"],
                     "buildID":result["buildID"],**observed,"pass":same})
        print(name,observed["exit"],"Accepted" if same else "Rejected",flush=True)
    passed = all(r["pass"] for r in rows)
    args.report.write_text(json.dumps({"format":"AURA.Core1.R9Compatibility/1","compiler":sha(args.compiler),
        "baseline":reference["compiler"],"cases":rows,"pass":passed},indent=2,sort_keys=True)+"\n")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

