"""Qualify transaction-local lowering attachment against the exact pre-O6 indexer."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
NATIVE=ROOT/"native/core1-compiler"
BASE="3b5b941e8a1b80082f49373e765c8ee4aa7c0248"
sys.path.insert(0,str(NATIVE))
from ai_query import diff
from publication import canonical, digest


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


def product(archive,program):
    path=ROOT/"evidence/core1"/(archive+".zip")
    with ZipFile(path) as z:
        prefix=program+"/program.build/"
        manifest=json.loads(z.read(program+"/program.manifest.json"))
        fields=[]
        for name in ("resolved.cj1","semantic-plan.json","lowering-map.json"):
            raw=z.read(prefix+name)
            assert digest(raw)==manifest["intermediates"][name]
            fields.append(json.loads(raw))
        assert digest(z.read(program+"/program"))==manifest["artifactHash"]
    return tuple(fields),{"archive":digest(path.read_bytes()),"buildID":manifest["buildID"]}


def compare(legacy,current,product):
    model,plan,lowering=product
    expected=legacy.build(model,plan,lowering=lowering)
    partial=current.build(model,plan)
    assert partial==legacy.build(model,plan)
    # Retain the exact object that was used to check pre-build contracts.
    current.attach_lowering(partial,lowering)
    assert canonical(partial)==canonical(expected)==canonical(current.build(model,plan,lowering=lowering))
    nodes=partial["nodes"]
    bindings=[b for node in nodes.values() for b in node.get("origin",[])]
    return expected,{"hash":digest(canonical(partial)),"nodes":len(nodes),"edges":len(partial["edges"]),
                     "specializations":len(plan["specializations"]),
                     "normalized":sum(o["sourceOp"]!=o["opcode"] for f in plan["functions"] for o in f["operations"]),
                     "withRanges":sum(bool(b.get("assemblyLines")) for b in bindings),
                     "emptyRanges":sum(b.get("assemblyLines")==[] for b in bindings),
                     "missingRanges":sum("assemblyLines" not in b for b in bindings),
                     "unboundSourceOps":sum(n.get("origin")==[] for n in nodes.values())}


def boundary_cases(legacy,current,fixture):
    # R16-issued ids in this real product are unique. Give two specializations
    # the same local site label in a projection-only fixture to test scoping.
    model,plan,lowering=deepcopy(fixture)
    names=list(plan["specializations"])
    assert len(names)==2
    funcs={f["id"]:f for f in plan["functions"]}
    label="o6-local-site"
    partial={"functions":{}}
    for ordinal,name in enumerate(names):
        op=funcs[name]["operations"][0]
        op["id"]=label
        partial["functions"][name]={"lines":[[10+ordinal,10+ordinal,label]]}
    remaining=[name for name in funcs if name not in names]
    partial["functions"][remaining[0]]={"lines":[]}
    partial["functions"][remaining[1]]={}
    index,counts=compare(legacy,current,(model,plan,partial))
    bindings=[b for n in index["nodes"].values() for b in n.get("origin",[]) if b["producerID"]==label]
    found={index["nodes"][b["instance"]]["name"]:b["assemblyLines"] for b in bindings}
    assert found=={name:[[10+i,10+i]] for i,name in enumerate(names)}
    assert counts["missingRanges"] and counts["emptyRanges"]
    # The existing diagnostic path also indexes source occurrences before a
    # plan exists. A lowering table alone cannot manufacture their origins.
    unadmitted=current.build(model,None)
    current.attach_lowering(unadmitted,lowering)
    assert unadmitted==legacy.build(model,None,lowering=lowering)
    empty=sum(n.get("origin")==[] for n in unadmitted["nodes"].values())
    assert empty>0
    return {"syntheticSharedLabel":found,"sparseLowering":counts,"sourceOperationsWithoutBinding":empty}


class CountedEdges(list):
    """Count rows consumed, including scans that terminate early."""
    def __init__(self,rows):
        super().__init__(rows)
        self.passes=0
        self.visits=0

    def __iter__(self):
        self.passes+=1
        for row in super().__iter__():
            self.visits+=1
            yield row


def diff_edges(previous,current,expected):
    inputs=[{**index,"edges":CountedEdges(index["edges"])} for index in (previous,current)]
    assert diff(*inputs)==expected
    return {name:{"passes":index["edges"].passes,"visits":index["edges"].visits}
            for name,index in zip(("baseRevision","candidateRevision"),inputs)}


def published_q8(label):
    folder=ROOT/"build/core1/o6/bench/base"/label
    leaves=("index.json","revision.json","program.manifest.json","program.build/resolved.cj1",
            "program.build/semantic-plan.json","program.build/lowering-map.json")
    if folder.is_dir():
        raw={leaf:(folder/leaf).read_bytes() for leaf in leaves}
    else:
        with ZipFile(ROOT/"evidence/optimization/o6-products.zip") as bundle:
            raw={leaf:bundle.read(f"base/{label}/{leaf}") for leaf in leaves}
    revision,manifest=(json.loads(raw[name]) for name in leaves[1:3])
    assert revision["files"]["index"]==digest(raw["index.json"]) and revision["buildID"]==manifest["buildID"]
    assert all(digest(raw[name])==manifest["intermediates"][Path(name).name] for name in leaves[3:])
    return json.loads(raw["index.json"]), tuple(json.loads(raw[name]) for name in leaves[3:]), revision["files"]["index"]


def measure(legacy,current,prior,product,accepted):
    model,plan,lowering=product
    context={"namespace":accepted["project"],
             "anchors":{tuple(row["path"]):uid for uid,row in accepted["nodes"].items() if row["path"] is not None},
             "visibility":{uid:"public" for uid,row in accepted["nodes"].items() if row["public"]}}
    def transaction(which):
        start=perf_counter_ns()
        if which=="base":
            semantic=legacy.build(model,plan,**context)
            diff(prior,semantic)
            final=legacy.build(model,plan,lowering=lowering,**context)
        else:
            final=current.build(model,plan,**context)
            current.attach_lowering(final,lowering)
        delta=diff(prior,final)
        elapsed=perf_counter_ns()-start
        return elapsed,final,delta
    _,old_index,old_diff=transaction("base")
    assert old_index==accepted and old_diff==diff(prior,accepted)
    assert old_diff["added"] and old_diff["semantic"]
    assert transaction("candidate")[1:]==(old_index,old_diff)
    # Outside the wall series. The discarded pre-lowering diff and the one
    # retained at publication must both cover the same actual dependency rows.
    earlier=diff_edges(prior,legacy.build(model,plan,**context),old_diff)
    final=diff_edges(prior,accepted,old_diff)
    assert earlier==final
    pairs=[]
    for order in (("base","base"),("base","base"),("base","candidate"),("candidate","base"),
                  ("base","candidate"),("candidate","base")):
        durations=[]
        for which in order:
            cost,index,change=transaction(which)
            assert index==old_index and change==old_diff
            durations.append(cost)
        pairs.append({"order":order,"wallNs":durations})
    return {"warmup":"one of each","pairs":pairs,"indexHash":digest(canonical(old_index)),
            "diffHash":digest(canonical(old_diff)),"edgeScansPerDiff":final,
            "scope":"index and diff inside one Q8 transaction, verified lowering in memory; excludes compiler, I/O and publication"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate",type=Path,default=NATIVE/"ai_index.py")
    args=parser.parse_args()
    old=subprocess.check_output(["git","show",BASE+":native/core1-compiler/ai_index.py"],cwd=ROOT)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"base_index.py"
        path.write_bytes(old)
        legacy=module("o6_old_index",path)
        current=module("o6_new_index",args.candidate)
        labels={"q8-before":("r19-q1-u64-products","q1-u64"),"q8-after":("r19-q8-products","q8"),
                "q3":("r19-q3-products","q3"),"pmm":("r17-products","physical")}
        inputs={}
        pins={}
        output={}
        for label,source in labels.items():
            inputs[label],pins[label]=product(*source)
            _,output[label]=compare(legacy,current,inputs[label])
        assert output["q3"]["specializations"]==2 and output["q3"]["normalized"]
        boundaries=boundary_cases(legacy,current,inputs["q3"])
        before,_,old_pin=published_q8("original")
        after,product_after,new_pin=published_q8("edited")
        pins["measuredQ8"]={"originalIndex":old_pin,"editedIndex":new_pin}
        pairs=measure(legacy,current,before,product_after,after)
    data={"format":"AURA.O6.IndexComparison/1","baseline":BASE,"oldIndexer":digest(old),
          "candidateIndexer":digest(args.candidate.read_bytes()),"driver":digest(Path(__file__).read_bytes()),
          "inputs":pins,"equivalence":output,"boundaries":boundaries,"comparison":pairs}
    (ROOT/"evidence/optimization/o6-index.json").write_bytes(canonical(data)+b"\n")
    print("Accepted four complete indices, specialization dispatch, sparse origins and Q8 Diff")


if __name__=="__main__":
    main()
