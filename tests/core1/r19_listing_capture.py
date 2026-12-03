"""Capture the actual R18 rejection before changing its verifier. Run against the R18 sources."""
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from allocation_package import canonical, write_archive
from r16_suite import ROOT, EVIDENCE, cli as driver, control, load, sha

sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import bootstrap
from frontend import Diagnostic
import consistency_native
import tempfile


BASE="642ee6f868bb305e2ccfcf5b8a7e5f218e3852f2"


def main():
    verifier=ROOT/"native/core1-compiler/consistency_machine.py"
    baseline=subprocess.check_output(["git","-c","safe.directory="+str(ROOT),"-C",ROOT,"show",
                                      BASE+":native/core1-compiler/consistency_machine.py"])
    assert verifier.read_bytes()==baseline,"capture requires the historical G01 verifier"
    root=ROOT/"examples/physical-memory"
    files={}
    with TemporaryDirectory(prefix="aura-r19-capture-") as tmp:
        work=Path(tmp)
        clean=driver("build",root/"project.cj1","--output",work/"control")
        reference=load(EVIDENCE/"r11-build-manifest.json")
        observed=control("physical",work/"control",work,reference)
        assert sha(work/"control")==clean["artifactHash"]
        source=work/"inputs"
        shutil.copytree(root,source)
        entry=source/"project.cj1"
        model=load(entry)
        model["project"]["requires"].append({"id":"data-model","version":1})
        model["project"]["catalogs"]["data-model"]=1
        entry.write_bytes(canonical(model))
        for path in source.glob("*.cj1"):
            files["source/"+path.name]=path.read_bytes()

        @contextmanager
        def capture_dir(*args,**kwargs):
            # Observe the compiler's actual scratch output, before its normal cleanup.
            with TemporaryDirectory(*args,**kwargs) as folder:
                try:
                    yield folder
                finally:
                    prefix=kwargs.get("prefix")
                    if prefix==".r2-build-":
                        names=["structured.s","structured.o","structured-program","semantic-plan.json",
                               "sir.json","resolved.cj1"]
                    elif prefix=="aura-r16-as-":
                        names=["listing","unit.o"]
                    else:
                        names=[]
                    for name in names:
                        files["rejected/"+name]=(Path(folder)/name).read_bytes()

        original=consistency_native.attest
        def capture_trace(folder,plan,sir,image,trace):
            files["rejected/lowering-map.json"]=canonical(consistency_native.carrier(plan,sir,trace,folder))
            return original(folder,plan,sir,image,trace)

        with patch.object(tempfile,"TemporaryDirectory",capture_dir),patch.object(consistency_native,"attest",capture_trace), \
             patch.object(sys,"argv",["aura","build",str(entry),"--output",str(work/"rejected")]):
            try:
                cli.main()
            except Diagnostic as exc:
                error=cli.diagnostic_record(exc)
                assert error["code"]=="StageObjectMismatch" and not (work/"rejected").exists(),error
            else:
                raise AssertionError("historical verifier unexpectedly accepted the migration")
    assembly=files["rejected/structured.s"].decode("ascii").splitlines()
    for raw in files["rejected/listing"].decode("ascii").splitlines():
        left,sep,display=raw.partition("\t")
        fields=left.split()
        if sep and fields and fields[0].isdigit() and display!=assembly[int(fields[0])-1]:
            line=int(fields[0])
            original=assembly[line-1]
            break
    else:
        raise AssertionError("no differing source row")
    assert line==11256 and error["detail"]=={"detail":"listing source","operation":line}
    assert original.startswith(display) and len(original)>len(display)
    assert files["rejected/structured.o"]==files["rejected/unit.o"]
    record={"format":"AURA.R19.ListingCapture/1","baseline":BASE,"control":{"buildID":clean["buildID"],
            "elf":clean["artifactHash"],"observation":observed},"candidate":{"diagnostic":error,
            "argv":["as","--64","--listing-lhs-width=4","--listing-rhs-width=65536","-aln=<listing>",
                    "<structured.s>","-o","<unit.o>"],"assembler":subprocess.check_output(["as","--version"],text=True).splitlines()[0],
            "line":line,"source":original,"raw":raw,"display":display,"sourceLength":len(original),
            "displayLength":len(display),"firstDifferentByteOffset":len(display),"equalReassembly":True}}
    files["observations.json"]=canonical(record)
    archive=EVIDENCE/"r19-g01-baseline.zip"
    write_archive(archive,files)
    print("Captured original line",line,"with",len(original),"source bytes and",len(display),
          "display bytes.",archive.name,sha(archive),flush=True)


if __name__=="__main__":
    main()
