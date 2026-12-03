"""Check cross-module foreign exports against the R16 bridge program."""
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from ai_common import Fault
from ai_incremental import analyze
from ai_index import build
from ai_patch import apply_patch, check_contracts


def named(index,kind,name):
    return next(n for n in index["nodes"].values() if n["kind"]==kind and n["name"]==name)


def refuses(model,index,changes,subject):
    before=json.dumps(model)
    try:
        apply_patch(model,index,changes)
    except Fault as exc:
        assert exc.code=="DependencyConflict" and exc.context["element"]==subject,exc
        assert json.dumps(model)==before
    else:
        raise AssertionError("private function retains a public foreign binding")


def main():
    model=json.loads((ROOT/"examples/system-machine/bridge.cj1").read_bytes())
    plan,_,_=analyze(model)
    base=build(model,plan)
    swap=named(base,"function","swap")
    binding=named(base,"binding","swap")
    project=base["project"]
    add_module={"op":"add","kind":"module","target":project,"as":"m",
                "value":{"id":"implementation","types":[],"functions":[]}}
    move={"op":"move","target":swap["id"],"to":"$m"}
    ack={"op":"acknowledge","target":binding["id"],"expect":{"hash":binding["hash"]}}
    changes=[add_module,move,ack]
    split,hints,vis=apply_patch(model,base,changes)
    plan,_,_=analyze(split)
    after=build(split,plan,namespace=project,anchors=hints,visibility=vis)
    check_contracts(base,after,changes)
    moved=after["nodes"][swap["id"]]
    assert moved["qualified"]=="implementation.swap" and moved["public"]
    assert any(e["kind"]=="export" and e["source"]==binding["id"] and e["target"]==swap["id"]
               for e in after["edges"])
    private={"op":"visibility","target":swap["id"],"value":"private"}
    refuses(split,after,[private],swap["id"])
    refuses(model,base,[private,add_module,move],swap["id"])

    # First hide an unexported function. Only the *later* module declaration
    # introduces a foreign binding for it. Both preparation orders must fail.
    module=named(base,"module","bridge")
    simple={"id":"simpleSwap","params":[["p","Pair"]],"result":"Pair","locals":[],"body":[["return","p"]]}
    add_function={"op":"add","kind":"function","target":module["id"],"value":simple}
    prepared,hints,vis=apply_patch(model,base,[add_function])
    plan,_,_=analyze(prepared)
    ready=build(prepared,plan,namespace=project,anchors=hints,visibility=vis)
    fn=named(ready,"function","simpleSwap")["id"]
    declaration={"id":"newExport","signature":"Transform","symbol":"bridge_next_swap","function":"simpleSwap"}
    new_module={**add_module,"value":{**add_module["value"],"foreign":{"signatures":[],"bindings":[declaration]}}}
    private_new={"op":"visibility","target":fn,"value":"private"}
    for batch in ([private_new,new_module],[new_module,private_new]):
        refuses(prepared,ready,batch,fn)
    print("Accepted: R16 bridge move with cross-module export, four private/export refusals")


if __name__=="__main__":
    main()
