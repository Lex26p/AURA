"""CJ1/1 byte codec and W0 fixture projections. No language execution."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def data(path):
    return json.loads((ROOT / path).read_text(encoding="utf8"))


PROFILE = data("schemas/cj1-profile.json")
OPS = {x["opID"]: x for x in data("catalog/operations.json")["operations"]}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "DuplicateKey")
        result[key] = value
    return result


def integer(token):
    need(re.fullmatch(r"0|[1-9][0-9]{0,9}", token) and int(token) <= 4294967295, "IntegerRange")
    return int(token)


def bad_number(_):
    raise ValueError("IntegerRange")


def decode(raw):
    need(len(raw) <= PROFILE["maxDocumentBytes"], "ResourceLimit")
    s = raw.decode("utf8")
    need(not s.startswith("\ufeff"), "BOM")
    depth, quoted, escaped = 0, False, False
    for char in s:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted:
            depth += int(char in "{[") - int(char in "}]")
            need(depth <= PROFILE["maxDepth"], "ResourceLimit")
    value = json.loads(s, object_pairs_hook=object_pairs, parse_int=integer,
                       parse_float=bad_number, parse_constant=bad_number)
    validate(value)
    return value


def validate(v, depth=0):
    need(depth <= PROFILE["maxDepth"], "ResourceLimit")
    if isinstance(v, (list, dict)):
        need(len(v) <= PROFILE["maxCollectionItems"], "ResourceLimit")
        if isinstance(v, dict):
            for k in v:
                need(re.fullmatch(PROFILE["keyPattern"], k), "SchemaKey")
        for x in (v.values() if isinstance(v, dict) else v):
            validate(x, depth + 1)
    elif isinstance(v, str):
        need(not re.search(r"[\ud800-\udfff]", v), "Surrogate")
        need(len(v.encode()) <= PROFILE["maxStringBytes"], "ResourceLimit")
    elif type(v) is int:
        need(0 <= v <= 4294967295, "IntegerRange")
    else:
        need(v is None or type(v) is bool, "ValueKind")


def wire(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(",", ":")).encode()


def ordered(values, key):
    keys = [key(v) for v in values]
    need(len(set(keys)) == len(keys), "DuplicateID")
    return [v for _, v in sorted(zip(keys, values), key=lambda row: row[0])]


def normalize(v, role=""):
    if isinstance(v, dict):
        out = {k: normalize(x, k) for k, x in v.items()}
        if "op" in v and v["op"] in OPS:
            out["args"] = [normalize(x, r) for r, x in zip(OPS[v["op"]]["wire"], v["args"], strict=True)]
        return out
    if not isinstance(v, list):
        return v
    a = [normalize(x) for x in v]
    if role == "parents" and a:
        need(len(set(a)) == len(a), "DuplicateID")
        return a[:1] + sorted(a[1:])
    if role in ("modules","imports","exports","definitions","blocks","records"):
        return ordered(a, lambda x: x["id"])
    if role in ("requires","ensures","ports","effects"):
        return ordered(a, wire)
    if role == "regions":
        return ordered(a, lambda x: x["formal"] if isinstance(x,dict) else x)
    if role == "identities":
        return ordered(a, lambda x: (x["module"],x.get("def","")))
    if role in ("locks","cases","mappings") or role == "fields" and a and "field" in a[0]:
        key = {"locks":"dependency","cases":"tag","mappings":"from","fields":"field"}[role]
        return ordered(a, lambda x: x[key])
    return a


def encode(v):
    validate(v)
    b = wire(normalize(v))
    need(len(b) <= PROFILE["maxDocumentBytes"], "ResourceLimit")
    return b


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def digest(tag, v):
    return sha(("aura:" + tag + ":1\0").encode("ascii") + encode(v))


def public_view(module, view, project):
    defs = {x["id"]: x for x in module["definitions"]}
    slots = []
    for e in sorted(module["exports"], key=lambda x:x["id"]):
        if e["view"] != view:
            continue
        d = defs[e["target"]]
        fact = {k:v for k,v in d.items() if k not in ("body","initial")}
        if d["kind"] == "function":
            fact["contract"] = d["body"]["contract"]
        slots.append({"id":e["id"],"definition":fact})
    # Collect only type declarations actually exposed by this view.
    layouts = {}
    def visit(value):
        if isinstance(value,list):
            for item in value:
                visit(item)
        elif isinstance(value,dict):
            if "nominal" in value:
                key = value["nominal"]
                identity = (key["module"],key["def"])
                if identity in layouts:
                    return
                if identity[0] == module["id"]:
                    target = defs.get(identity[1],{})
                    need(target.get("kind") in ("record","enum"),"MissingTarget")
                    layouts[identity] = {"key":key,"layout":target}
                    visit(target.get("fields",[]))
                else:
                    imports = [i for i in module["imports"] if i["expected"]==key]
                    need(bool(imports),"MissingImport")
                    routes = [{"provider":i["provider"],"view":i["view"],"slot":i["slot"],"interface":i["interface"]}
                              for i in sorted(imports,key=lambda x:x["id"])]
                    layouts[identity] = {"key":key,"routes":routes}
            else:
                for item in value.values():
                    visit(item)
    visit(slots)
    return {"project":project,"module":module["id"],"view":view,"slots":slots,
            "profile":"Core0","opVersion":1,"codecVersion":1,"platform":"linux-x64/1",
            "typeFacts":[layouts[k] for k in sorted(layouts)]}


def module_hash(project, m):
    return digest("record", {"kind":"module","owner":project,"value":m})


def package(project, modules, change="initial", parents=()):
    records = [{"id":m["id"],"hash":module_hash(project["id"],m)} for m in modules]
    ids = [{"module":m["id"],"def":d["id"],"birth":"initial","live":True}
           for m in modules for d in m["definitions"]]
    ids.extend({"module":m["id"],"birth":"initial","live":True} for m in modules)
    snapshot = {"project":digest("record",{"kind":"project","value":project}),
                "records":records,"identities":ids,"locks":[]}
    rev = {"project":project["id"],"root":digest("root",snapshot),"parents":list(parents),"changeID":change}
    return {"project":project,"modules":modules,"snapshot":snapshot,"revision":rev,"revisionID":digest("revision",rev)}
