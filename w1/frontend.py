"""Public W1 API. Results own immutable bytes and require no subsequent I/O."""
import json
from dataclasses import dataclass
from pathlib import Path

from .input import Reader, closure, select as pin
from .references import bind_bodies
from .resolve import Structure
from .wire import HASH, Failure, Where, canonical, cj1, decode, require, same_digest


@dataclass(frozen=True,slots=True)
class Result:
    revision: str
    root: str
    generation: int
    project: str
    _bytes: bytes

    def export_result(self):
        return self._bytes

    def model(self):
        """A caller-owned copy, including all pinned dependencies."""
        return json.loads(self._bytes)

    def inspect(self):
        obj=self.model()
        return {k:obj[k] for k in ("version","status","project","revision","root","generation",
                                   "schemaVersions","languageProfile","targetProfile","resolvedModules")}


def resolve(pinned, *, export_view=None):
    packages,total=closure(pinned)
    structure=Structure(packages)
    bind_bodies(structure)
    primary=packages[pinned.revision]["project"]
    if export_view is not None:
        mid,view=export_view
        key=(primary["id"],mid)
        require(key in structure.modules,"MissingTarget","binding",Where(revision=pinned.revision),"view owner ModuleID")
        require(any(v==view for v,_ in structure.exports[key]),"ClosedExport","binding",structure.contexts[key],"published view")
        return canonical(structure.view(key,view,structure.contexts[key]),structure.contexts[key])
    exports=[{"owner":list(k),"view":view,"slot":slot,"definition":exp["target"]}
             for k in structure.order for (view,slot),exp in sorted(structure.exports[k].items())]
    definitions=[{"owner":list(k),"definition":did,"kind":d["kind"]}
                 for k in structure.order for did,d in sorted(structure.defs[k].items())]
    obj={"version":1,"status":"StructurallyValid","revision":pinned.revision,"root":pinned.root,
         "generation":pinned.generation,"project":primary["id"],"languageProfile":["Core0","Mod/1"],
         "targetProfile":primary["platform"],"schemaVersions":{k:primary[k] for k in ("schema","cj1","operations","numeric","codecs")},
         "resolvedModules":[list(k) for k in structure.order],"resolvedDefinitions":definitions,
         "importGraph":{"order":[list(k) for k in structure.order],
                       "edges":sorted(structure.edges,key=lambda e:(e["from"],e["binding"]))},
         "exportIndex":exports,"originMap":sorted(structure.origins,key=lambda e:(e["project"],e["module"],e["definition"])),
         "packages":[packages[rev] for rev in sorted(packages)]}
    return Result(pinned.revision,pinned.root,pinned.generation,primary["id"],cj1.wire(obj))


def load(path,**options):
    return resolve(pin(path,**options))


def read_interface(path,expected):
    ctx=Where()
    require(isinstance(expected,str) and HASH.fullmatch(expected),"InvalidManifest","open",ctx,"pinned InterfaceHash required")
    raw=Reader(Path(path).parent).read(path,ctx)
    same_digest(expected,cj1.sha(b"aura:interface:1\0"+raw),ctx,"verified public view")
    obj=decode(raw,ctx)
    keys={"project","module","view","slots","profile","opVersion","codecVersion","platform","typeFacts"}
    require(isinstance(obj,dict) and set(obj)==keys and obj["profile"]=="Core0","InvalidManifest","structure",ctx,"W0 interface projection")
    require(canonical(obj,ctx)==raw,"InvalidCJ1","structure",ctx,"canonical public projection")
    return obj
