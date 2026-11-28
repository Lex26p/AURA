"""Submit a valid carrier for a different computation at the actual pre-W5 admission point."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from allocation_contracts import ROOT, sha
import sys
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import flow_backend
import flow_build
from frontend import Diagnostic


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r9/compiler/core1c")
    p.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r9-stage-gate.json")
    args=p.parse_args()
    model=json.loads((ROOT/"examples/flow/search.cj1").read_bytes())
    actual_gate=flow_build.encoding_gate
    def substitute(model,plan,carrier,encode):
        other=deepcopy(plan)
        constants=[op for fn in other["functions"] for b in fn["blocks"] for op in b["ops"] if op["op"]=="const"]
        constants[0]["value"] ^= 1
        foreign=flow_backend.encode(model,other)
        assert foreign!=carrier.read_bytes()
        carrier.write_bytes(foreign)
        return actual_gate(model,plan,carrier,encode)
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        output=work/"program"
        # A failed publication must also preserve an existing accepted revision.
        with TemporaryDirectory(dir=work) as first:
            ok=cli.build_program(model,output,args.compiler,Path(first))
            assert ok["published"]
        before=sha(output)
        manifest=Path(str(output)+".manifest.json")
        before_manifest=sha(manifest)
        with TemporaryDirectory(dir=work) as second, patch.object(flow_build,"encoding_gate",substitute), \
                patch.object(cli,"checked_backend",side_effect=AssertionError("unadmitted carrier reached W5")):
            try:
                cli.build_program(model,output,args.compiler,Path(second))
            except Diagnostic as exc:
                assert exc.code=="CarrierPlanMismatch" and exc.stage=="carrier"
                assert exc.detail["stageInput"]!=exc.detail["expected"]
                error={"code":exc.code,"stage":exc.stage,"lastAccepted":exc.last_accepted,"hashes":exc.detail}
            else:
                raise AssertionError("changed input admitted")
        assert sha(output)==before and sha(manifest)==before_manifest
        report={"pass":True,"compiler":sha(args.compiler),"preservedELF":before,
                "preservedManifest":before_manifest,"published":False,"backendInvoked":False,"diagnostic":error}
        args.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
        print(error["code"],"previous ELF and manifest preserved")


if __name__=="__main__":
    main()

