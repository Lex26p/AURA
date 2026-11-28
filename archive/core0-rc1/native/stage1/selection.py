"""Select the published compiler revision with the bounded backend owner check."""
import argparse
from copy import deepcopy
from pathlib import Path

from native.frontend.config import binding
from native.stage1 import backend_revision, project
from w1.wire import cj1
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire

SELECTOR=project.HERE/"compiler-revision.json"


def load(publish=False):
    sources,parent,_=project.load()
    base,previous=sources["backend"]
    raw,backend=backend_revision.derive(base,previous)
    sources["backend"]=raw,backend
    imports,locks,providers=project.interfaces(sources)
    root=deepcopy(parent)
    module,=root["modules"]
    module["imports"]=imports
    root["snapshot"]["records"][0]["hash"]=cj1.module_hash(root["project"]["id"],module)
    root["snapshot"]["locks"]=locks
    root["revision"].update(parents=[parent["revisionID"]],changeID="stage1-backend-null-owner",
                            root=cj1.digest("root",root["snapshot"]))
    root["revisionID"]=cj1.digest("revision",root["revision"])
    selection={"format":"AURA.CompilerSourceSelection/1","project":root["project"]["id"],
               "parentSource":"native/stage1/compiler.cj1","parent":parent["revisionID"],
               "revision":root["revisionID"],"root":root["revision"]["root"],"sourceHash":sha(cj1.encode(root)),
               "backend":{"parentSource":"native/backend/backend.cj1","parentHash":sha(base),
                          "parent":previous["revisionID"],"delta":"native/stage1/dom-null-guard.json",
                          "deltaHash":sha(bounded(backend_revision.GUARD)),"revision":backend["revisionID"],
                          "root":backend["revision"]["root"],"sourceHash":sha(raw),
                          "providerRevision":providers["backend"]["revisionID"]}}
    if publish:
        atomic(SELECTOR,wire(selection))
    else:
        check(bounded(SELECTOR)==wire(selection),"BuildIdentity","published compiler source selection")
    return sources,root,providers


def finish(plan,out):
    spec=parse(bounded(SELECTOR))
    record=plan["components"]["backend"]
    check((plan["revision"],plan["root"],record["sourceHash"],record["providerRevision"])==
          (spec["revision"],spec["root"],spec["backend"]["sourceHash"],spec["backend"]["providerRevision"]),
          "BuildIdentity","selected normalized source and W5 unit plan")
    record["source"]="native/stage1/compiler-revision.json#backend"
    plan["sourceSelection"]=spec
    atomic(out/"objects.json",wire(plan))


def link(out):
    from native.stage1 import link as linker
    plan=parse(bounded(out/"objects.json"))
    spec=bounded(SELECTOR)
    check(plan["sourceSelection"]==parse(spec)
          and plan["stage0Inputs"]["bootstrap"]["nativeTools"]["sourceSelection"]==sha(spec),
          "BuildIdentity","compiler source selection at link")
    with binding(linker,"load",load):
        return linker.link(out)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    action=parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--publish",action="store_true")
    action.add_argument("--link",type=Path,metavar="OUTPUT")
    args=parser.parse_args()
    if args.publish:
        load(True)
    else:
        link(args.link.resolve())
