"""A base-resolved rename must keep a retained member projection's referent."""
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from ai_common import Fault
from ai_incremental import analyze
from ai_index import build
from ai_patch import apply_patch, check_contracts


def qualified(index,kind,name):
    return next(n["id"] for n in index["nodes"].values() if n["kind"]==kind and n["qualified"]==name)


def candidate(model,index,changes):
    result,anchors,visibility=apply_patch(model,index,changes)
    plan,_,_=analyze(result)
    return result,build(result,plan,namespace=index["project"],anchors=anchors,visibility=visibility)


def main():
    with ZipFile(ROOT/"evidence/core1/r16-products.zip") as archive:
        model=json.loads(archive.read("physical/program.build/resolved.cj1"))
        plan=json.loads(archive.read("physical/program.build/semantic-plan.json"))
    original=build(model,plan)
    module=qualified(original,"module","buddy")
    peer={"id":"PeerSpan","fields":[["start","U64"],["pages","U64"]]}
    function={"id":"readSampleSpan","params":[["s","Span"]],"locals":[],"result":"U64","body":[["return","s.start"]]}
    setup=[{"op":"add","target":module,"kind":"type","value":peer},
           {"op":"add","target":module,"kind":"function","value":function}]
    source,index=candidate(model,original,setup)
    owner=qualified(index,"function","buddy.readSampleSpan")
    start=qualified(index,"field","buddy.Span.start")
    pages=qualified(index,"field","buddy.Span.pages")
    peer_pages=qualified(index,"field","buddy.PeerSpan.pages")
    operation=qualified(index,"operation","buddy.readSampleSpan.return")
    changes=[{"op":"signature","target":owner,"value":{"params":[["s","PeerSpan"]]}},
             {"op":"rename","target":pages,"name":"oldPages"},
             {"op":"rename","target":start,"name":"pages"}]
    # Both resulting projections are valid U64 values. Static typing alone
    # admits the candidate, but this retained return would read a different ID.
    _,after=candidate(source,index,changes)
    assert any(e.get("operation")==operation and e["target"]==peer_pages for e in after["edges"])
    try:
        check_contracts(index,after,changes)
    except Fault as exc:
        assert exc.code=="DependencyConflict" and exc.context["operation"]==operation
        assert exc.context["expected"]==start and exc.context["actual"]==peer_pages
    else:
        raise AssertionError("silent rebind to PeerSpan.pages")

    replacement={"op":"replace","target":operation,"value":["return","s.pages"]}
    explicit=[replacement,*changes]
    _,after=candidate(source,index,explicit)
    assert operation not in after["nodes"]
    check_contracts(index,after,explicit)
    print("Accepted: rejected retained projection retargeting and admitted explicit PMM replacement")


if __name__=="__main__":
    main()
