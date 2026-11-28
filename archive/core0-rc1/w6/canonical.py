"""Independent Core0 source identity, namespaces and normative schema checks."""
import hashlib
import json
import re
from graphlib import CycleError, TopologicalSorter
from functools import cache
from pathlib import Path
from jsonschema import Draft202012Validator
from .common import Issue


BASE = Path(__file__).resolve().parents[1]


def data(path):
    return json.loads((BASE / path).read_bytes())


OPS = {row["opID"]: row for row in data("catalog/operations.json")["operations"]}
FORMS = {row["id"]: row for row in data("catalog/results.json")["forms"]}


def wire(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def digest(kind, obj):
    return "sha256:" + hashlib.sha256(("aura:" + kind + ":1\0").encode("ascii") + wire(obj)).hexdigest()


def demand(ok, code, path, expected=None, observed=None):
    if not ok:
        def description(val):
            raw = wire(val)
            return val if len(raw) < 1536 else {"bytes": len(raw), "SHA256": hashlib.sha256(raw).hexdigest()}
        raise Issue(code, {"path": path, "expected": description(expected), "observed": description(observed)})


def equal(actual, expected, code, path):
    if type(actual) != type(expected) or wire(actual) != wire(expected):
        demand(False, code, path, expected, actual)


def unique(rows, key, path):
    table = {key(row): row for row in rows}
    demand(len(table) == len(rows), "DuplicateID", path)
    return table


def nodes(block):
    return [*block["operations"], block["terminator"]]


def source_values(n):
    for role, arg in zip(OPS[n["op"]]["wire"], n["args"], strict=True):
        if role == "v":
            yield arg
        elif role == "values":
            yield from arg
        elif role == "fields":
            yield from (f["value"] for f in arg)
        elif role == "edge":
            yield from arg["args"]
        elif role == "cases":
            for case in arg:
                yield from case["edge"]["args"]


def arms(n):
    op, args = n["op"], n["args"]
    if op in ("matchResult", "enum.match"):
        return [(case["tag"], case["edge"]) for case in args[1]]
    if op == "result.propagate":
        return [("Ok", args[1])]
    if op.startswith("array.") and op != "array.make":
        return list(zip(("Ok", "Bounds"), args[-2:], strict=True))
    if op == "br":
        return [("jump", args[0])]
    if op == "condbr":
        return list(zip(("true", "false"), args[-2:], strict=True))
    return []


@cache
def schema():
    return Draft202012Validator(data("schemas/core0.json"))


def cj1_domain(obj):
    profile=data("schemas/cj1-profile.json")
    stack=[(obj,0)]
    while stack:
        node,depth=stack.pop()
        if depth>profile["maxDepth"] or isinstance(node,(dict,list)) and len(node)>profile["maxCollectionItems"]:
            raise Issue("ResourceLimit","CJ1 source collections/depth","Unknown")
        if isinstance(node,dict):
            demand(all(re.fullmatch(profile["keyPattern"],k) for k in node),"CJ1Key","/source")
            stack.extend((v,depth+1) for v in node.values())
        elif isinstance(node,list):
            stack.extend((v,depth+1) for v in node)
        elif isinstance(node,str):
            demand(not re.search(r"[\ud800-\udfff]",node),"CJ1String","/source")
            if len(node.encode("utf8"))>profile["maxStringBytes"]:
                raise Issue("ResourceLimit","CJ1 string bytes","Unknown")
        elif type(node) is not bool:
            demand(type(node) is int and 0<=node<=0xffffffff,"CJ1Scalar","/source")
    if len(wire(obj))>profile["maxDocumentBytes"]:
        raise Issue("ResourceLimit","CJ1 document bytes","Unknown")


def acyclic(graph,code,path):
    try:
        list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        raise Issue(code,{"path":path,"cycle":str(exc)[:1024]}) from exc


def canonical_order(obj, role=""):
    """Check already-normalized W5 source closure without invoking the CJ1 publisher."""
    if isinstance(obj, dict):
        for name, value in obj.items():
            if name == "args" and "op" in obj and obj["op"] in OPS:
                for arg, desc in zip(value, OPS[obj["op"]]["wire"], strict=True):
                    canonical_order(arg, desc)
            else:
                canonical_order(value, name)
    elif isinstance(obj, list):
        if role in {"imports", "definitions", "exports", "blocks", "records", "modules"}:
            keys = [r["id"] for r in obj]
        elif role in {"requires", "ensures", "ports", "effects"}:
            keys = [wire(r) for r in obj]
        elif role in {"locks", "cases", "mappings"}:
            field = {"locks": "dependency", "cases": "tag", "mappings": "from"}[role]
            keys = [r[field] for r in obj]
        elif role == "regions":
            keys = [r["formal"] if isinstance(r, dict) else r for r in obj]
        elif role == "identities":
            keys = [(r["module"], r.get("def", "")) for r in obj]
        elif role == "fields" and obj and "field" in obj[0]:
            keys = [r["field"] for r in obj]
        elif role == "parents":
            demand(len(set(obj)) == len(obj), "DuplicateID", role)
            keys = obj[1:]
        else:
            keys = []
        demand(keys == sorted(keys) and len(set(keys)) == len(keys), "CanonicalOrder", role)
        for child in obj:
            canonical_order(child)


def view(mod, name, pid):
    decls = {d["id"]: d for d in mod["definitions"]}
    slots = []
    for export in mod["exports"]:
        if export["view"] == name:
            d = decls[export["target"]]
            fact = {k:v for k,v in d.items() if k not in ("body", "initial")}
            if d["kind"] == "function":
                fact["contract"] = d["body"]["contract"]
            slots.append({"id": export["id"], "definition": fact})
    layouts = {}
    queue = list(slots)
    while queue:
        obj = queue.pop()
        if isinstance(obj, list):
            queue.extend(obj)
        elif isinstance(obj, dict):
            if "nominal" not in obj:
                queue.extend(obj.values())
            else:
                address = obj["nominal"]
                key = (address["module"], address["def"])
                if key in layouts:
                    continue
                if key[0] == mod["id"]:
                    decl = decls[key[1]]
                    layouts[key] = {"key": address, "layout": decl}
                    queue.extend(decl.get("fields", []))
                else:
                    routes = [{k:r[k] for k in ("provider","view","slot","interface")}
                              for r in mod["imports"] if r["expected"] == address]
                    demand(bool(routes), "SourceReference", "/exports/nominal", address)
                    layouts[key] = {"key": address, "routes": routes}
    return {"project":pid,"module":mod["id"],"view":name,"slots":slots,"profile":"Core0",
            "opVersion":1,"codecVersion":1,"platform":"linux-x64/1","typeFacts":[layouts[k] for k in sorted(layouts)]}


class Source:
    def __init__(self, packages, manifest, *, full=False):
        self.packages = packages
        self.defs, self.modules, self.owners, self.revs, self.bindings = {}, {}, {}, {}, {}
        self.origins, self.exports, self.routes = [], [], []
        self.ports = {}
        self.project = manifest["project"]
        self.revision = manifest["revision"]
        self.root = manifest["root"]
        seen = set()
        for p in packages:
            pj = p["project"]
            pid = pj["id"]
            path = "/source/" + pid
            demand(pid not in self.revs, "DuplicateID", path)
            self.revs[pid] = p["revisionID"]
            self.ports[pid] = pj["ports"]
            if full:
                cj1_domain(p)
                for md in p["modules"]:
                    for dd in md["definitions"]:
                        for bb in dd.get("body",{}).get("blocks",[]):
                            for nn in nodes(bb):
                                demand(nn.get("op") in OPS,"SourceOperation",path+"/"+md["id"]+"/"+dd["id"]+"/"+nn["id"],observed=nn.get("op"))
                err = next(schema().iter_errors(p), None)
                if err:
                    raise Issue("CanonicalSchema", {"path":path + "/" + "/".join(map(str, err.absolute_path)), "rule":err.validator})
                canonical_order(p)
                record = lambda kind,value: digest("record", {"kind":kind, "value":value, **({"owner":pid} if kind=="module" else {})})
                equal(p["snapshot"]["project"], record("project", pj), "SourceContentDigest", path+"/project")
                equal(p["snapshot"]["records"], [{"id":m["id"],"hash":record("module",m)} for m in p["modules"]],
                      "SourceContentDigest", path+"/records")
                equal(p["revision"]["root"], digest("root", p["snapshot"]), "SnapshotRoot", path+"/root")
                equal(p["revisionID"], digest("revision", p["revision"]), "RevisionID", path+"/revisionID")
                equal(p["revision"]["project"], pid, "SourceIdentity", path+"/revision/project")
            live = set()
            for i, mod in enumerate(p["modules"]):
                mid = mod["id"]
                demand(mid not in self.owners, "DuplicateID", path+"/modules/"+mid)
                self.owners[mid] = pid
                self.modules[mid] = mod
                live.add((mid,""))
                for j, d in enumerate(mod["definitions"]):
                    k = (pid,mid,d["id"])
                    demand(k not in self.defs, "DuplicateID", path+"/definitions")
                    self.defs[k] = d
                    live.add((mid,d["id"]))
                    org = {"project":pid,"module":mid,"definition":d["id"],"revision":p["revisionID"],
                           "path":f"/modules/{i}/definitions/{j}"}
                    if d["kind"] == "function":
                        org["blocks"] = [{"block":b["id"],"operations":[n["id"] for n in b["operations"]],
                                          "terminator":b["terminator"]["id"]} for b in d["body"]["blocks"]]
                    self.origins.append(org)
                for ex in mod["exports"]:
                    target = self.defs.get((pid,mid,ex["target"]))
                    demand(target and target["visibility"]=="public", "SourceReference", path+"/exports", ex)
                    self.exports.append({"owner":[pid,mid],"view":ex["view"],"slot":ex["id"],"definition":ex["target"]})
            if full:
                registered = {(r["module"],r.get("def","")) for r in p["snapshot"]["identities"] if r["live"]}
                demand(registered == live, "SourceIdentity", path+"/identities")
            if pid == self.project:
                equal(p["revisionID"], self.revision, "PinnedRevision", path+"/revisionID")
                equal(p["revision"]["root"], self.root, "PinnedRoot", path+"/root")
                self.primary = p
                seen.add(pid)
        demand(self.project in seen, "PinnedProject", "/source")
        self.origins.sort(key=lambda r:(r["project"],r["module"],r["definition"]))
        projects = {p["revisionID"]:p for p in packages}
        locked = set()
        for p in packages:
            pid = p["project"]["id"]
            locks = {r["dependency"]:r for r in p["snapshot"]["locks"]}
            for lock in locks.values():
                peer = projects.get(lock["revision"])
                demand(peer and peer["project"]["id"] == lock["project"], "SourceLock", "/locks", lock)
                locked.add(lock["revision"])
            for mod in p["modules"]:
                mid = mod["id"]
                for r in mod["imports"]:
                    target = r["expected"]
                    owner = (locks[r["dependency"]]["project"] if "dependency" in r else pid)
                    dest = (owner,r["provider"],target["def"])
                    path = "/source/"+mid+"/imports/"+r["id"]
                    demand(dest in self.defs and target["module"]==dest[1], "SourceReference", path)
                    exp = {"owner":list(dest[:2]), "view":r["view"],"slot":r["slot"],"definition":dest[2]}
                    demand(exp in self.exports, "SourceReference", path, exp)
                    if full:
                        equal(r["interface"],digest("interface",view(self.modules[dest[1]],r["view"],owner)),"InterfaceHash",path)
                        if "dependency" in r:
                            lock=locks[r["dependency"]]
                            equal([lock[k] for k in ("module","view","slot","interface")],
                                  [r[k] for k in ("provider","view","slot","interface")],"SourceLock",path)
                    self.bindings[mid,r["id"]] = dest
                    self.routes.append({"kind":"directImport","from":[pid,mid],"to":list(dest[:2]),
                                        "definition":dest[2],"binding":r["id"],"view":r["view"],"slot":r["slot"]})
        if full:
            graph={rev:{row["revision"] for row in pkg["snapshot"]["locks"]} for rev,pkg in projects.items()}
            acyclic(graph,"SourceLockCycle","/source/locks")
            demand(set(projects) == locked|{self.revision}, "SourceClosure", "/source/locks")
            imports={r["from"][1]:set() for r in self.routes}
            for r in self.routes: imports[r["from"][1]].add(r["to"][1])
            acyclic(imports,"SourceModuleCycle","/source/imports")
            parents={mid:{m["parent"]} if "parent" in m else set() for mid,m in self.modules.items()}
            demand(all(p in self.modules and self.owners[p]==self.owners[ch] for ch,ps in parents.items() for p in ps),
                   "SourceParent","/source/modules")
            acyclic(parents,"SourceParent","/source/modules")
            self.validate_refs()

    def qualified(self,t):
        if isinstance(t,list):
            return [self.qualified(x) for x in t]
        if not isinstance(t,dict):
            return t
        if "nominal" in t:
            loc=t["nominal"]
            k=(self.owners.get(loc["module"]),loc["module"],loc["def"])
            demand(k in self.defs and self.defs[k]["kind"] in ("enum","record"),"SourceType","/nominal",loc)
            return {"nominal":{"project":k[0],"module":k[1],"def":k[2]}}
        return {k:self.qualified(v) for k,v in t.items()}

    def callee(self,k,ref):
        if "binding" in ref:
            dest=self.bindings.get((k[1],ref["binding"]))
        else:
            dest=(*k[:2],ref["local"])
        demand(dest in self.defs and self.defs[dest]["kind"]=="function","SourceReference","/source/"+"/".join(k)+"/call",ref)
        return dest

    def validate_refs(self):
        for k,d in self.defs.items():
            self.qualified(d)
            routes={target for (mid,_),target in self.bindings.items() if mid==k[1]}
            queue=[d]
            while queue:
                part=queue.pop()
                if isinstance(part,list):queue.extend(part)
                elif isinstance(part,dict):
                    if set(part)=={"module","def"} and part["module"]!=k[1]:
                        addr=(self.owners.get(part["module"]),part["module"],part["def"])
                        demand(addr in routes,"SourceReference","/source/"+"/".join(k),part)
                    queue.extend(part.values())
            if d["kind"] != "function":
                continue
            body=d["body"]
            path="/source/"+"/".join(k)
            params=unique(body["contract"]["parameters"],lambda p:p["id"],path+"/params")
            blocks=unique(body["blocks"],lambda b:b["id"],path+"/blocks")
            points=unique([n for b in blocks.values() for n in nodes(b)],lambda n:n["id"],path+"/nodes")
            demand(body["entry"] in blocks,"SourceReference",path+"/entry")
            for b in blocks.values():
                for n in nodes(b):
                    op=n["op"]; here=path+"/"+b["id"]+"/"+n["id"]
                    meta=OPS.get(op)
                    demand(meta and meta["version"]==n["version"] and meta["terminator"]==(n is b["terminator"]),
                           "SourceOperation",here,op)
                    if op in ("return","return.unit"):
                        ref=n["args"][0] if n["args"] else {"unit":True}
                        if "block" in ref:
                            inferred=next((x["type"] for x in blocks[ref["block"]]["parameters"] if x["id"]==ref["param"]),None)
                        elif "param" in ref:
                            inferred=params.get(ref["param"],{}).get("type")
                        else:
                            inferred={"u8":"U8","u32":"U32","unit":"Unit","bool":"Bool"}.get(next(iter(ref)))
                        if inferred is not None:
                            equal(body["contract"]["result"],inferred,"SourceContract",here)
                    if op == "call":
                        self.callee(k,n["args"][0])
                    if op.startswith("port."):
                        demand({"kind":"Emit","port":"stdout"} in body["contract"]["effects"],"SourceEffect",here)
                        demand(("stdout034/1" if op=="port.emit034" else "stdout.bytes/1") in self.ports[k[0]],"SourcePort",here)
                    for arm,e in arms(n):
                        demand(e["target"] in blocks,"SourceReference",here+"/edge/"+arm)
                    for ref in source_values(n):
                        if "node" in ref:
                            demand(ref["node"] in points and not OPS[points[ref["node"]]["op"]]["terminator"],
                                   "SourceReference",here+"/operand",ref)
                        elif "block" in ref:
                            target=blocks.get(ref["block"],{})
                            demand(any(p["id"]==ref["param"] for p in target.get("parameters",[])),"SourceReference",here+"/operand",ref)
                        elif "param" in ref:
                            demand(ref["param"] in params,"SourceReference",here+"/operand",ref)

