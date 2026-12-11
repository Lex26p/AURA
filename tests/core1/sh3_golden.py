"""Reproduce local registration, including partial tables, with the frozen pre-SH3 producer."""
import argparse
from copy import deepcopy
from pathlib import Path
import inspect
import json
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from sh2_golden import SOURCES, encode, sha

ROOT = Path(__file__).resolve().parents[2]
BASE = "dc000e258d002328c209e8034fccf2315a6e2fd7"
PIN = ROOT/"evidence/self-hosting/sh3-golden.json"
# Expected local prefix counts and the first diagnostic of the entire project.
EXPECTED = {
    "original":(4,7,None), "separateTables":(4,8,None),
    "bothDuplicates":(4,0,"DuplicateDefinition"), "emptyDuplicate":(4,0,"DuplicateDefinition"),
    "missingShape":(4,7,"InvalidCore1CJ1"), "duplicateBadParams":(4,7,"DuplicateDefinition"),
    "badBindingFirst":(4,0,"DuplicateBinding"), "builtin":(0,0,"DuplicateDefinition"),
    "previousType":(0,0,"DuplicateDefinition"), "previousFunction":(4,0,"DuplicateDefinition"),
    "laterLayout":(4,7,"UnknownType"), "laterModule":(4,7,"DuplicateDefinition"),
    "duplicateFunction":(4,7,"DuplicateDefinition"), "middle":(4,2,"DuplicateDefinition")}


def cases(base):
    for label in EXPECTED:
        model = deepcopy(base)
        m = model["modules"][1]
        types, funcs = m["types"], m["functions"]
        if label == "separateTables":
            funcs.append({"id":"MapWindow","params":[],"locals":[],"result":"U64","body":[["return",1]]})
        if label == "bothDuplicates":
            types.append(deepcopy(types[0]))
            funcs.append(deepcopy(funcs[0]))
        if label == "emptyDuplicate":
            types.append({"id":"MapWindow","fields":[]})
        if label == "missingShape":
            funcs.append({"id":"mapCode"})
        if label == "duplicateBadParams":
            funcs.append({**deepcopy(funcs[0]),"params":"x"})
        if label == "badBindingFirst":
            funcs[0]["params"] = [["p","U64"],["p","U64"]]
            funcs.append(deepcopy(funcs[0]))
        if label in ("builtin","previousType"):
            types[0]["id"] = "U64" if label=="builtin" else "Span"
        if label == "previousFunction":
            funcs[0]["id"] = "buddyOk"
        if label == "laterLayout":
            types[0]["fields"][0][1] = "NoSuchType"
        if label == "laterModule":
            model["modules"][2]["functions"][0]["id"] = "mapCode"
        if label == "duplicateFunction":
            funcs.append(deepcopy(funcs[0]))
        if label == "middle":
            funcs.insert(2,deepcopy(funcs[0]))
        yield label,model


def rows(analysis, selected):
    """Derive references by object identity but retain insertion order of the consumer dictionaries."""
    refs = {id(d):i for i,d in enumerate([*selected["types"], *selected["functions"]])}
    out = []
    for name,obj in analysis.decls.items():
        if id(obj) in refs:
            out.append({"ordinal":len(out),"kind":"type","key":name,"qualified":analysis.type_origins[name],"ref":refs[id(obj)]})
    for name,(owner,obj) in analysis.funcs.items():
        if id(obj) in refs:
            out.append({"ordinal":len(out),"kind":"function","key":name,"qualified":owner+"."+name,"ref":refs[id(obj)]})
    return out


def capture(tree,tmp):
    sys.path[:0] = [str(tree/"native/core1-compiler"),str(tree/"tools")]
    import cli
    import structured_build
    from flow_wire import FlowPolicy
    from frontend import Diagnostic
    from core1_profile import ProfileError, read_project_with_size
    from structured_semantic import Analysis
    project = tree/"examples/physical-memory/project.cj1"
    header,_,size = read_project_with_size(project)
    base,_ = structured_build.resolve(header,project.parent,size)
    native = tmp/"r9"
    with ZipFile(tree/"evidence/core1/r9-products.zip") as archive:
        native.write_bytes(archive.read("compiler/core1c"))
    assert sha(native.read_bytes()) == json.loads((tree/"evidence/core1/r9-compiler.manifest.json").read_bytes())["artifactHash"]
    native.chmod(0o500)
    source,first = inspect.getsourcelines(Analysis.__init__)
    loop = first+next(i for i,line in enumerate(source) if "for module in array(" in line)
    results = {}
    for label,model in cases(base):
        selected = model["modules"][1]
        accepted = []
        a = Analysis.__new__(Analysis)
        def watch(frame,event,arg):
            if frame.f_code is Analysis.__init__.__code__:
                if event=="line" and frame.f_lineno==loop and frame.f_locals.get("module") is selected:
                    accepted.append(rows(a,selected))
                return watch
            return None
        fault = None
        try:
            sys.settrace(watch)
            try:
                Analysis.__init__(a,model,FlowPolicy(native))
            finally:
                sys.settrace(None)
            a.run()
        except (Diagnostic,ProfileError) as exc:
            fault = {**cli.diagnostic_record(exc),"lastAccepted":exc.last_accepted}
        assert len(accepted)<=1 and (accepted or fault)
        records = accepted[0] if accepted else rows(a,selected)
        t,f,code=EXPECTED[label]
        assert [r["kind"] for r in records] == ["type"]*t+["function"]*f and (fault and fault["code"])==code,(label,fault)
        assert bool(accepted) == (code is None or label in ("laterLayout","laterModule")),label
        results[label]={"modelHash":sha(encode(model)),"moduleHash":sha(encode(selected)),"rows":records,
                        "local":"Accepted" if accepted else "Rejected","localFault":None if accepted else fault,"projectFault":fault}
    assert [r["key"] for r in results["original"]["rows"]]==["MapWindow","MapEntry","MapRun","MapStatus","mapCode",
                "mapWindowStatus","mapEarlier","mapSort","mapAppend","mapNormalize","mapPopulate"]
    return {"format":"AURA.SH3.HistoricalRegistration/1","revision":BASE,"r9":sha(native.read_bytes()),"cases":results}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--issue",type=Path,help="write a new owner oracle, never overwrite an existing one")
    args=p.parse_args()
    with TemporaryDirectory(prefix="sh3-oracle-") as d:
        tmp=Path(d)
        subprocess.run(["git","archive","-o",tmp/"baseline.tar",BASE,*SOURCES],cwd=ROOT,check=True)
        with tarfile.open(tmp/"baseline.tar") as archive:
            archive.extractall(tmp/"tree",filter="data")
        observed=capture(tmp/"tree",tmp)
    if args.issue:
        with args.issue.open("xb") as f:
            f.write(encode(observed)+b"\n")
    else:
        assert observed==json.loads(PIN.read_bytes()),"historical registration differs"
    print("Verified 14 historical registration outcomes and actual insertion prefixes")
