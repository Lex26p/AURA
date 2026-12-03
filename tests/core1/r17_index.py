"""Check the R17 projection independently against the five sealed R16 bundles."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from ai_common import Fault
from ai_graph import cycle_route
from ai_index import anchors, at, build, track
from ai_query import diff, read


def main():
    evidence={}
    with ZipFile(ROOT/"evidence/core1/r16-products.zip") as archive:
        for project in ("physical","virtual","regions","elf","scheduler"):
            def load(name):
                return json.loads(archive.read(project+"/program.build/"+name))
            model,plan,lowering=map(load,("resolved.cj1","semantic-plan.json","lowering-map.json"))
            index=build(model,plan,lowering=lowering)
            nodes=index["nodes"]
            seen={ref["producerID"] for n in nodes.values() for ref in n.get("origin",[])}
            expected={op["id"] for fn in plan["functions"] for op in fn["operations"]}
            assert seen==expected
            calls=[n for n in nodes.values() if n["kind"]=="operation" and n["name"]=="call"]
            raw={(n["id"],at(model,n["path"])[1]) for n in calls}
            edges={(e["operation"],nodes[e["target"]]["name"]) for e in index["edges"] if e["kind"]=="call" and "path" in e}
            assert raw<=edges
            field_edges=[e for e in index["edges"] if e["kind"]=="field" and "path" in e]
            for e in field_edges:
                actual=at(model,e["path"])
                if "segment" in e:
                    actual=actual.split(".")[e["segment"]]
                assert actual==nodes[e["target"]]["name"]
            q={"kind":"function","limit":2}
            p=read(index,model,"inspect",q,"revision-1")
            assert len(p["items"])==2 and "body" not in p["items"][0] and p["nextCursor"]
            next_page=read(index,model,"inspect",{**q,"cursor":p["nextCursor"]},"revision-1")
            assert not ({n["id"] for n in p["items"]}&{n["id"] for n in next_page["items"]})
            try:
                read(index,model,"inspect",{**q,"cursor":p["nextCursor"]},"revision-2")
            except Fault as exc:
                assert exc.code=="StaleID"
            else:
                raise AssertionError("cursor crossed revisions")
            k=p["items"][0]["id"]
            page=read(index,model,"get",{"id":k,"body":True,"limit":1},"revision-1")["item"]["body"]
            assert len(page["items"])==1 and page["items"][0]["source"][0]==nodes[page["items"][0]["id"]]["name"]
            first_op=read(index,model,"get",{"id":page["items"][0]["id"]},"revision-1")["item"]
            assert first_op["block"]["owner"]==k and first_op["block"]["role"]=="body" and "operands" in first_op
            evidence[project]={"semanticOccurrences":len(seen),"nodes":dict(Counter(n["kind"] for n in nodes.values())),
                               "resolvedFieldReferences":len(field_edges),"edges":len(index["edges"])}
            if project=="physical":
                # Verify retained logical identity when a real source list moves;
                # JSON key order has no bearing on any identity or digest.
                staged=deepcopy(model)
                known=track(staged,index)
                staged["modules"].reverse()
                again=build(staged,plan,namespace=index["project"],anchors=anchors(staged,known),seed="other")
                assert set(again["nodes"])==set(nodes)
                assert not diff(index,again)["semantic"]
                for uid,row in nodes.items():
                    assert again["nodes"][uid]["version"]==row["version"]
                large=max((n for n in nodes.values() if n["kind"]=="function"),
                          key=lambda n:len(at(model,n["path"])["body"]))
                partial={"id":large["id"],"part":["source","body"],"limit":1}
                first=read(index,model,"get",partial,"revision-1")["item"]
                second=read(index,model,"get",{**partial,"cursor":first["nextCursor"]},"revision-1")["item"]
                assert first["items"][0]["key"]==0 and second["items"][0]["key"]==1 and first["total"]>1
                cyclic=deepcopy(model)
                source_type=cyclic["modules"][0]["types"][0]
                source_type["fields"][0][1]=source_type["id"]
                invalid=build(cyclic,None)
                route=cycle_route(invalid)
                assert len(route)==2 and route[0]==route[1] and invalid["nodes"][route[0]]["name"]==source_type["id"]
                entry=index["entry"]
                start=next(n for n in nodes.values() if n["qualified"]==entry and n["kind"]=="function")
                impact=read(index,model,"query",{"relation":"impact","id":start["id"],"mode":"body"},"revision-1")
                assert {r["id"] for r in impact["items"]}=={start["id"],start["module"]}
                evidence[project].update(partialBody=first["total"],closedCycle=route,privateChangeScope=impact["total"])
                src=deepcopy(model)
                first_index=build(src,None,namespace=index["project"])
                ids=track(src,first_index)
                statements=at(src,large["path"])["body"]
                statements.insert(0,["do",0])
                inserted=build(src,None,namespace=index["project"],anchors=anchors(src,ids),seed="insert")
                initial_diff=diff(first_index,inserted)
                assert not any(r["aspect"]=="control" for r in initial_diff["semantic"])
                ids=track(src,inserted)
                statements[1],statements[2]=statements[2],statements[1]
                exchanged=build(src,None,namespace=index["project"],anchors=anchors(src,ids),seed="move")
                order_diff=diff(inserted,exchanged)
                assert any(r["aspect"]=="control" for r in order_diff["semantic"])
                evidence[project]["insertionPreservedSiblings"]=True
                evidence[project]["reorderingDetected"]=True
    path=ROOT/"evidence/core1/r17-index.json"
    path.write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
    print("Accepted all five source indices, R16 occurrence coverage, scoped references and revision-bound reads")


if __name__=="__main__":
    main()
