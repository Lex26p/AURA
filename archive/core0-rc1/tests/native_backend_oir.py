"""Targeted W8.7 translation and detached-validation trials using pinned native SIR."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.backend.api import Backend
from native.frontend.api import load
from native.semantic.api import compile_result
from w3.api import build, validate
from w3.wire import oir_hash


def variants(name, reference):
    def altered(fn):
        value=deepcopy(reference)
        fn(value,value["functions"][0]["blocks"][0])
        value["oirHash"]=oir_hash(value)
        return value

    def swap(value,block):
        block["operations"][:2]=reversed(block["operations"][:2])

    if name=="independent":
        yield "independent-reschedule",altered(swap),"Accepted"
        yield "forged-origin",altered(lambda obj,b:b["operations"][0]["origin"].update(node="unknown")),"Rejected"
        yield "broken-type",altered(lambda obj,b:b["operations"][0].update(type="Bool")),"Rejected"
        yield "wrong-snapshot",altered(lambda obj,b:obj.update(root="sha256:"+"0"*64)),"Rejected"
        yield "stale-domain-hash",dict(reference,oirHash="sha256:"+"0"*64),"Rejected"
    elif name=="history":
        def drop_edge(obj,block):
            deps=next(node["dependencies"]["memory"] for node in block["operations"]
                      if any(e["from"]!="$entry" for e in node["dependencies"]["memory"]))
            deps.remove(next(e for e in deps if e["from"]!="$entry"))
        yield "missing-memory-dependency",altered(drop_edge),"Rejected"
    elif name=="diamond":
        yield "broken-edge",altered(lambda obj,b:obj["functions"][0]["edges"][0].update(to="missing")),"Rejected"
        def forge_dominator(obj,block):
            dom=obj["functions"][0]["cfg"]["immediateDominator"]
            assert dom["blend"]=="begin"
            dom["blend"]="ice"
        yield "false-diamond-dominator",altered(forge_dominator),"Rejected"
    elif name=="notifications":
        def drop_effect(obj,block):
            deps=next(n["dependencies"]["effect"] for n in block["operations"]
                      if any(e["kind"]=="port-order" for e in n["dependencies"]["effect"]))
            deps.remove(next(e for e in deps if e["kind"]=="port-order"))
        yield "lost-port-order",altered(drop_effect),"Rejected"


def trials(component):
    results=[]
    with Backend(implementation_dir=component) as backend:
        for name in ("independent","diamond","counter","exits","history","array","notifications","errors","record","loop-memory"):
            path=ROOT/"w3/examples"/(name+".cj1")
            src=compile_result(load(path,mode="native"),mode="native")
            expected=build(src)
            cases=list(variants(name,expected.model()))
            controls=[validate(v,src)["status"] for _,v,_ in cases]
            with ExitStack() as guards:
                for fn in ("w3.api.build","w3.graph.build_function","w3.dependencies.decorate",
                           "w3.ssa_check.verify_graph","w3.validation.check_artifact"):
                    guards.enter_context(patch(fn,side_effect=AssertionError("Native called "+fn)))
                got=backend.oir(src)
                identical=got.export_result()==expected.export_result()
                assert identical,(name,got.oir_hash,expected.oir_hash)
                results.append({"case":name,"sirHash":src.sir_hash,"oirHash":got.oir_hash,"byteEqual":identical})
                for (title,candidate,status),control in zip(cases,controls,strict=True):
                    report=backend.validate("oir",src,candidate)
                    assert control==status==report["status"],(title,control,report)
                    results.append({"case":title,"control":control,"observed":report["status"],
                                    "diagnostic":report.get("diagnostic",{}).get("code")})
        return {"status":"Accepted","image":backend.stats["image"],"cases":results}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--component",type=Path)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    result=trials(args.component)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print(result["status"],len(result["cases"]),result["image"])
