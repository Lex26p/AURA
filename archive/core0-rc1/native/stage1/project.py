"""Open the canonical compiler sources and resolve their Mod/1 platform interface."""
from copy import deepcopy
from graphlib import TopologicalSorter
from pathlib import Path

from w1.wire import cj1
from w2.tests import programs as c
from w4.isa import function_symbol

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = {n: ROOT/"native"/n/(n+".cj1") for n in ("frontend","semantic","backend","driver")}
SOURCES["integer"] = ROOT/"native/cj1/uint-token.cj1"
# The names are the existing public ELF adapter entry points. The contracts,
# source bodies and implementation dependencies come only from canonical CJ1.
PORTS = {
    "frontend": "decode schema resolve validateBodies prepareProof compareProof storePick storeLocks".split(),
    "semantic": ("sInventory tLayouts tDeclarations typeStatics typeIndices typeGraph typeControlFlow "
                 "typeOrder typeExternal typeFunctions memoryAnalyze effectsAnalyze semBuild semValidate "
                 "svFunctions svCertificates semCheckSeal").split(),
    "backend": "jGet boHash bmHash boValidate bmValidate boBuild bmAllocate bmBuildPlans baEmit".split(),
    "driver": "dInit dNext dFinish dReuse dHosted".split(),
    "integer": ["parse"],
}
PREFIX = dict(frontend="F",semantic="S",backend="B",driver="D",integer="I")


def pin(path):
    raw = path.read_bytes()
    p = cj1.decode(raw)
    if (cj1.encode(p) != raw or cj1.digest("revision",p["revision"]) != p["revisionID"]
            or cj1.digest("root",p["snapshot"]) != p["revision"]["root"]
            or cj1.digest("record",{"kind":"project","value":p["project"]}) != p["snapshot"]["project"]):
        raise ValueError(("canonical project pin",str(path)))
    ids = {r["id"]:r["hash"] for r in p["snapshot"]["records"]}
    if ids != {m["id"]:cj1.module_hash(p["project"]["id"],m) for m in p["modules"]}:
        raise ValueError(("canonical module pin",str(path)))
    return raw,p


def graph(rows):
    deps = {row["id"]:{op["args"][0]["local"] for block in row["body"]["blocks"]
                        for op in block["operations"] if op["op"]=="call"} for row in rows}
    if set().union(*deps.values()) - deps.keys():
        raise ValueError("missing definition in the pinned component graph")
    tuple(TopologicalSorter(deps).static_order())
    return deps


def interfaces(projects):
    """Root CJ1 + locked provider packages; the four original files have no export slots.

    W1 requires globally distinct module labels across providers. Project the four
    original 'app' modules under their component names, keeping definition bodies,
    contracts, project ID and an explicit immutable parent revision.
    """
    imports, locks, providers = [], [], {}
    for name,(_,p) in projects.items():
        pid = p["project"]["id"]
        module = next(m for m in p["modules"] if m["id"] == ("token" if name=="integer" else "app"))
        if name != "integer":
            module = {**module,"id":name,
                      "exports":[{"id":"s."+n,"target":n,"view":"api"} for n in PORTS[name]]}
            view_project={**p["project"],"entry":{**p["project"]["entry"],"module":name}}
            q = cj1.package(view_project,[module],change="stage1-interface",parents=[p["revisionID"]])
        else:
            q = p
        providers[name] = q
        interface = cj1.digest("interface", cj1.public_view(module,"api",pid))
        for target in PORTS[name]:
            dependency = name+"."+target
            edge = {"id":dependency,"provider":module["id"],"view":"api","slot":"s."+target,
                    "expected":{"module":module["id"],"def":target},"dependency":dependency,"interface":interface}
            imports.append(edge)
            locks.append({"dependency":dependency,"project":pid,"module":module["id"],"revision":q["revisionID"],
                          "slot":edge["slot"],"view":edge["view"],"interface":interface})
    return imports,locks,providers


def load(publish=False):
    projects = {name:pin(path) for name,path in SOURCES.items()}
    imports,locks,providers = interfaces(projects)
    source = HERE/"compiler.cj1"
    _,root = pin(source)
    if publish:
        # This updates import selectors and derived addresses only. Definitions,
        # including the actual executable entry, always come from compiler.cj1.
        module, = root["modules"]
        module["imports"] = imports
        root["snapshot"]["records"][0]["hash"] = cj1.module_hash(root["project"]["id"],module)
        root["snapshot"]["locks"] = locks
        root["revision"]["root"] = cj1.digest("root",root["snapshot"])
        root["revisionID"] = cj1.digest("revision",root["revision"])
        source.write_bytes(cj1.encode(root))
    elif (cj1.normalize(root["modules"][0]["imports"],"imports")!=cj1.normalize(imports,"imports")
          or cj1.normalize(root["snapshot"]["locks"],"locks")!=cj1.normalize(locks,"locks")):
        raise ValueError("compiler.cj1 differs from the pinned source interfaces; re-pin the source graph")
    return projects,root,providers


def unit_symbol(pid,name):
    return function_symbol([pid,"impl",name])


def header(projects,root):
    rows = ["/* Generated from pinned Mod/1 contracts. */","#pragma once","#include <stdint.h>"]
    for group,(_,p) in projects.items():
        if group == "integer":
            symbol = function_symbol([p["project"]["id"],"token","parse"])
            rows.append(f'extern void I_parse(void *, const uint8_t [10], uint32_t) __asm__("{symbol}");')
            continue
        # The platform can call only explicitly bound export slots in compiler.cj1.
        routes = root["modules"][0]["imports"]
        for f in p["modules"][0]["definitions"]:
            name = f["id"]
            if not any(e["id"] == group+"."+name for e in routes):
                continue
            sig = f["body"]["contract"]
            typ = sig["parameters"][0]["type"]
            if (sig["result"]!="U32" or not isinstance(typ,dict) or typ["ref"]!="write"
                    or any(param["type"]!="U32" for param in sig["parameters"][1:])):
                raise ValueError(("unsupported stage1 host call ABI",group,name))
            args = ", ".join(["uint32_t *",*(["uint32_t"]*(len(sig["parameters"])-1))])
            # dInit passes through the actual compiled Mod/1 project entry.
            symbol = (unit_symbol("auraStage1","start") if (group,name)==("driver","dInit")
                      else unit_symbol(p["project"]["id"],name))
            rows.append(f'extern uint32_t {PREFIX[group]}_{name}({args}) __asm__("{symbol}");')
    return ("\n".join(rows)+"\n").encode()
