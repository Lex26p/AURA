"""Place one named, resource-intensive definition in its own physical module."""
from native.semantic.build import make_module
from native.stage1.project import graph
from w5.support import check


SELECTOR="isolate-definition/1"


def split(projects,parent,name):
    group,pid,owner,raw,exports,imports=parent
    check(group in ("frontend","semantic","backend") and owner=="impl" and exports.count(name)==1
          and len(exports)>1,"InvalidRefinement","one existing definition in the projected component")
    base=projects[group][1]
    check(base["project"]["id"]==pid,"SnapshotMismatch","component owner")
    definitions={f["id"]:f for f in base["modules"][0]["definitions"]}
    selected=[definitions[n] for n in exports]
    check(make_module(selected,definitions,pid)==(raw,imports),"SnapshotMismatch","complete original projection")
    graph_edges=graph(list(definitions.values()))
    at=exports.index(name)
    result=[]
    for names in (exports[:at],[name],exports[at+1:]):
        if not names:
            continue
        source,required=make_module([definitions[n] for n in names],definitions,pid)
        check(sorted(set().union(*(graph_edges[n] for n in names))-set(names))==required,
              "SnapshotMismatch","complete visible call contracts")
        result.append((group,pid,owner,source,names,required))
    return result
