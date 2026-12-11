"""Exercise the frozen registration matrix through an actual public producer, with legacy registration disabled."""
import argparse
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from sh2_golden import encode,sha
from sh2_products import PROJECT,load,save
from sh3_golden import cases,PIN
from sh3_harness import events
from sh3_products import build


def fixture(source,base,model,root):
    shutil.copytree(source,root)
    for spec,old,new in zip(load(root/"project.cj1")["modules"],base["modules"],model["modules"],strict=True):
        if old!=new:
            (root/spec["source"]).write_bytes(encode(new))
    return root/"project.cj1"


def run(work,component):
    header=load(PROJECT)
    base={**header,"modules":[load(PROJECT.parent/s["source"]) for s in header["modules"]]}
    pins=load(PIN)["cases"]
    flags=["--sh3-index",component]
    guard=work/"guard"
    results={}
    def observe(label,model,folder):
        pin=pins[label]
        assert sha(encode(model))==pin["modelHash"]
        source=fixture(PROJECT.parent,base,model,folder/"src")
        out=folder/"program"
        fault=pin["projectFault"]
        report=build(source,out,flags,expected=fault["code"] if fault else None,hooks=(guard,"poison"))
        trace=events(guard)
        assert "memoryMap" not in [e.get("module") for e in trace if e["event"]=="legacy"]
        if fault:
            diag=dict(report["diagnostics"][0])
            receipt=diag.pop("sh3")
            phase=diag.pop("sh3Invocation")
            actual={**diag,"lastAccepted":report["lastAccepted"]}
            assert phase=="returned" and actual==fault and not report["published"] and not out.exists(),(label,report)
        else:
            actual=None
            receipt=load(Path(str(out)+".build")/"sh3-index.json")
        local=receipt["result"]
        assert receipt["modelHash"]==pin["moduleHash"] and receipt["rawHash"]==sha((source.parent/"map.cj1").read_bytes())
        assert receipt["reply"]["declarations"]==local["declarations"]==pin["rows"]
        assert local["status"]==pin["local"]
        first={**local["diagnostics"][0],"lastAccepted":local["lastAccepted"]} if local["diagnostics"] else None
        assert first==pin["localFault"],(label,first)
        if local["status"]=="Accepted":
            consumer,=[e["rows"] for e in trace if e["event"]=="consumer"]
            assert consumer==pin["rows"]
        return {"expected":pin["projectFault"],"actual":actual,"local":local,"native":receipt["reply"],
                "exit":int(fault is not None),"inputHash":receipt["inputHash"],"rawHash":receipt["rawHash"]}
    for label,model in cases(base):
        results[label]=observe(label,model,work/label)
        if label=="duplicateBadParams":
            assert results[label]==observe(label,model,work/"repeat-diagnostic")
    return {"T3":results,"repeat":"duplicateBadParams","expectedCases":len(pins)}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--component",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    with TemporaryDirectory(prefix="sh3-matrix-") as directory:
        save(a.output,run(Path(directory),a.component.absolute()))
    print("SH3 registration matrix matched the archived producer in all 14 cases")
