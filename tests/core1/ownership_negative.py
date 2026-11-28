"""Check affine ownership on both outcomes of a container insertion via the public compiler."""
import argparse
import json
from pathlib import Path
import tempfile

from flow_contracts import DEFAULT, ROOT, build, load, sha

EXAMPLE=ROOT/"examples/ownership/container.cj1"
CASES={
    "move-twice":"UseAfterMove",
    "copy-lease":"NonCopyValue",
    "move-borrowed-container":"BorrowConflict",
    "drop-borrowed-container":"BorrowConflict",
    "grow-borrowed-container":"BorrowConflict",
    "keep-inserted-owner":"UseAfterMove",
    "lose-refused-owner":"UntransferredOwner",
    "duplicate-refused-owner":"UseAfterMove",
    "output-required-for-provider-observer":"UndeclaredEffect",
}


def invalid(name):
    model=load(EXAMPLE)
    blocks=[block for module in model["modules"] for fn in module["functions"] for block in fn["blocks"]]
    if name=="output-required-for-provider-observer":
        run=next(fn for m in model["modules"] if m["id"]=="app" for fn in m["functions"] if fn["id"]=="run")
        run["effects"].remove("output")
    elif name in ("move-twice","copy-lease"):
        block,index,op=next((b,i,o) for b in blocks for i,o in enumerate(b["ops"]) if o["op"]=="lease.new")
        owner=op["id"]
        if name=="copy-lease":
            block["ops"].insert(index+1,{"op":"copy","id":"illegalCopy","value":owner})
        else:
            block["ops"][index+1:index+1]=[{"op":"move","id":v,"value":owner} for v in ("firstMove","secondMove")]
    else:
        block=next(b for b in blocks if b["term"]["op"]=="vec.push")
        push=block["term"]
        container,element=push["source"],push["value"]
        if name in ("move-borrowed-container","drop-borrowed-container","grow-borrowed-container"):
            block["ops"].append({"op":"vec.borrow","id":"activeLoan","source":container})
            if name!="grow-borrowed-container":
                kind="move" if name=="move-borrowed-container" else "drop"
                block["ops"].append({"op":kind,"id":"conflict","value":container})
        elif name=="keep-inserted-owner":
            push["ok"]["args"].append(element)
        elif name=="lose-refused-owner":
            args=push["error"]["args"]
            assert element in args,"fixture must retain the refused owner"
            args.remove(element)
        elif name=="duplicate-refused-owner":
            push["error"]["args"].append(element)
    return model


def verify(case,compiler,work):
    source=work/"input.cj1"
    source.write_bytes(json.dumps(invalid(case),sort_keys=True,separators=(",",":")).encode())
    report=build(source,work/"image",compiler)
    diagnostics=report.get("diagnostics",[])
    assert report["status"]=="Rejected" and report["stage"]=="flow" and report["lastAccepted"]=="frontend",report
    assert [d["code"] for d in diagnostics]==[CASES[case]] and not report["published"],report
    if case=="output-required-for-provider-observer":
        assert diagnostics[0]["detail"]["operation"]=="watch" and diagnostics[0]["detail"]["required"]==["output"]
    assert not list(work.glob("image*")),"rejected case left a build product"
    return {"id":case,"sourceHash":sha(source.read_bytes()),
            **{k:report[k] for k in ("status","stage","lastAccepted","published","diagnostics")}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=DEFAULT)
    parser.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r9-ownership-refusals.json")
    parser.add_argument("--case",choices=CASES,action="append")
    args=parser.parse_args()
    rows=[]
    for name in args.case or CASES:
        with tempfile.TemporaryDirectory() as tmp:
            rows.append(verify(name,args.compiler.absolute(),Path(tmp)))
        print(name,CASES[name],flush=True)
    doc={"format":"AURA.Core1.OwnerRefusals/1","status":"Accepted","compiler":sha(args.compiler.read_bytes()),"cases":rows}
    args.report.parent.mkdir(exist_ok=True,parents=True)
    args.report.write_text(json.dumps(doc,sort_keys=True,indent=2)+"\n",encoding="utf8")


if __name__=="__main__":
    main()
