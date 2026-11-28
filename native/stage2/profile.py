"""One bounded canonical compiler source snapshot and unit graph for both generations."""
import argparse
from copy import deepcopy
from functools import lru_cache
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.semantic.build import make_module,partition
from native.stage1 import build as small, dom_profile as dom, project, selection, wide_front
from w1.wire import cj1
from w5.publish import atomic
from w5.support import bounded, check, sha, wire

HERE=Path(__file__).resolve().parent
SELECTOR=HERE/"profile.json"
TABLES=HERE/"frontend-tables.json"


def dom_source(p,group):
    mod,=deepcopy(p["modules"])
    for f in mod["definitions"]:
        dom.remap_function(f,group)
    model=cj1.package(p["project"],[mod],change="compiler-arena-profile",parents=[p["revisionID"]])
    return cj1.encode(model),model


@lru_cache(maxsize=1)
def _source():
    projects,parent,_=selection.load()
    before={k:{"source":sha(raw),"revision":p["revisionID"]} for k,(raw,p) in projects.items()}
    f,raw,tables,_=wide_front.derive()
    projects["frontend"]=raw,f
    for group in ("semantic","backend"):
        projects[group]=dom_source(projects[group][1],group)
    imports,locks,providers=project.interfaces(projects)
    root=deepcopy(parent)
    mod,=root["modules"]
    mod["imports"]=imports
    root["snapshot"]["records"][0]["hash"]=cj1.module_hash(root["project"]["id"],mod)
    root["snapshot"]["locks"]=locks
    root["revision"].update(changeID="self-compiler-capacity",parents=[parent["revisionID"]],
                            root=cj1.digest("root",root["snapshot"]))
    root["revisionID"]=cj1.digest("revision",root["revision"])
    spec={"format":"AURA.SelfCompilerProfile/1","project":root["project"]["id"],"parent":parent["revisionID"],
          "revision":root["revisionID"],"root":root["revision"]["root"],"source":sha(cj1.encode(root)),
          "frontLayout":vars(wide_front.slots()),"domLayout":{"WORDS":dom.WORDS,"HBASE":dom.HBASE,"PBASE":dom.PBASE,
          "PLIMIT":dom.PLIMIT,"MAX_HANDLE":dom.HANDLES,"INPUT_LIMIT":dom.INPUT},"phaseBudget":10_000_000,
          "tables":{"frontend":sha(tables),**{k:sha(bounded(ROOT/f"native/{k}/literals.json")) for k in ("semantic","backend")}},
          "components":{k:{"parentSource":before[k]["source"],"parentRevision":before[k]["revision"],
                       "source":sha(raw),"revision":p["revisionID"],"root":p["revision"]["root"],
                       "providerRevision":providers[k]["revisionID"]} for k,(raw,p) in projects.items()}}
    return projects,root,providers,spec,tables


def load(publish=False):
    projects,root,providers,spec,tables=_source()
    if publish:
        atomic(TABLES,tables)
        atomic(SELECTOR,wire(spec))
    check(bounded(SELECTOR)==wire(spec) and bounded(TABLES)==tables,
          "BuildIdentity","selected compiler source snapshot and bounded tables")
    # W5's projection code copies the rows it edits. Protect these source values
    # from caller-owned edits across multiple selections within the same process.
    return deepcopy((projects,root,providers))


def tasks(projects,root):
    # Preserve the Stage 0 W5 compilation boundaries, including their complete
    # imported contracts. The independent source entry 'run' was not published
    # as a component symbol in W8.5–W8.7, and receives its own unit.
    units=[]
    for group in ("frontend","semantic","backend"):
        _,p=projects[group]
        pid=p["project"]["id"]
        defs={row["id"]:row for row in p["modules"][0]["definitions"]}
        _,base=project.pin(project.SOURCES[group])
        original=[row for row in base["modules"][0]["definitions"] if row["id"]!="run"]
        sets=[[f["id"] for f in rows] for _,rows in partition({group:original})]+[["run"]]
        expected=project.graph(list(defs.values()))
        for names in sets:
            raw,imports=make_module([defs[n] for n in names],defs,pid)
            check(sorted(set().union(*(expected[n] for n in names))-set(names))==imports,
                  "BuildIdentity","complete "+group+" call edges")
            units.append((group,pid,"impl",raw,names,imports))
    # The root has only its real dInit call and requires the existing Mod/1
    # projection of that binding. All five providers participate in this lookup.
    rest={k:v for k,v in projects.items() if k not in ("frontend","semantic","backend")}
    units.extend(small.tasks(rest,root))
    return units


def write_headers(out):
    projects,root,_=load()
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    atomic(out/"symbols.h",project.header(projects,root))
    f=wide_front.slots()
    values={"AURA_WIDE_WORDS":dom.WORDS,"AURA_FRONT_CAP":f.CAPACITY,"AURA_FRONT_NODES":f.MAX_NODES,
            **{"AURA_FRONT_"+key:getattr(f,key) for key in ("START","STOP","VALUE","SELECTED","PENDING")}}
    atomic(out/"capacity.h",("#pragma once\n"+"".join(f"#define {k} {v}u\n" for k,v in values.items())).encode())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",action="store_true")
    parser.add_argument("--headers",type=Path)
    args=parser.parse_args()
    projects,root,_=load(args.publish)
    if args.headers: write_headers(args.headers)
    print(root["revisionID"],root["revision"]["root"])
