"""Offline availability test. Hide LLVM in tool discovery and audit actual process launches."""
import os
from pathlib import Path
import shutil
import sys
from unittest.mock import patch
from w6.common import ROOT,BASE,need
from w6.evidence import publish
from w6.pipeline import validate


def main():
    original=shutil.which
    invoked=[]
    def discover(name,*args,**kwargs):
        return None if "llvm" in name else original(name,*args,**kwargs)
    def audit(event,args):
        if event=="subprocess.Popen":
            executable=os.fsdecode(args[0])
            invoked.append(Path(executable).name)
            need("llvm" not in executable.lower(),"UnexpectedLLVMExecution",executable)
    sys.addaudithook(audit)
    with patch.object(shutil,"which",discover):
        r=validate(ROOT/"w5/artifacts/programs/F-modules/F-modules",
                   source=ROOT/"w5/examples/F-modules.cj1",store=BASE/"results/evidence",fresh=True)
    need(r["status"]=="Accepted" and r["provenance"]["installedBuildTools"]["llvm-objdump-21"] is None,
         "MissingLLVMControl", r["diagnostics"])
    publish(BASE/"results/no-llvm.json",{"status":"Accepted","validationID":r["validationID"],
            "scope":"LLVM hidden from tool discovery in the offline validation process; operating-system installation retained",
            "executables":invoked,"stages":r["checked"],"validatorVersion":r["validatorVersion"]})
    print("Accepted",sorted(set(invoked)))


if __name__=="__main__":
    main()

