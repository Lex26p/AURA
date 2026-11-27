"""Checks for the published W0 corpus only. Not a program frontend."""
import copy
from jsonschema import Draft202012Validator

from cj1 import ROOT, OPS, data, decode, digest, encode, module_hash, need, public_view, sha
from legacy034 import adapt

SCHEMA = data("schemas/core0.json")
VALIDATOR = Draft202012Validator(SCHEMA)
FORMS = {x["id"]:x for x in data("catalog/results.json")["forms"]}


def apply_patch(base, patch):
    key = patch["path"].strip("/").split("/")
    obj = base
    for part in key[:-1]:
        obj = obj[int(part) if isinstance(obj,list) else part]
    index = int(key[-1]) if isinstance(obj,list) else key[-1]
    if patch["action"] == "insert":
        obj.insert(index,patch["value"])
    elif patch["action"] == "splice":
        obj[index:index] = patch["value"]
    else:
        obj[index] = patch["value"]


def valid_schema(kind, instance):
    scope = {"$defs":SCHEMA["$defs"],"$ref":"#/$defs/"+kind}
    return Draft202012Validator(scope).is_valid(instance)


def unique(rows):
    by_id = {r["id"]:r for r in rows}
    need(len(rows)==len(by_id),"DuplicateID")
    return by_id


def check_function(module, f, mods):
    body = f["body"]
    contract = body["contract"]
    blocks = unique(body["blocks"])
    need(body["entry"] in blocks,"BadTarget")
    params = {p["id"]:p["type"] for p in contract["parameters"]}
    nodes = [n for b in blocks.values() for n in b["operations"]+[b["terminator"]]]
    unique(nodes)
    effects = contract["effects"]

    for block in blocks.values():
        types, moved = {}, set()
        def value(arg):
            if type(arg) is int:
                raise ValueError("Schema")
            if "u8" in arg:
                need(type(arg["u8"]) is int and 0<=arg["u8"]<=255,"LiteralOutOfRange")
                return "U8"
            if "u32" in arg:
                return "U32"
            if "param" in arg and "block" not in arg:
                need(arg["param"] in params,"MissingTarget")
                return params[arg["param"]]
            if "block" in arg:
                need(arg["block"] == block["id"],"MissingTarget")
                scoped = {p["id"]:p["type"] for p in block["parameters"]}
                need(arg["param"] in scoped,"MissingTarget")
                return scoped[arg["param"]]
            need("node" in arg and arg["node"] in types and arg["slot"]==0,"MissingTarget")
            need(arg["node"] not in moved,"UseAfterMove")
            return types[arg["node"]]

        for i,n in enumerate(block["operations"]+[block["terminator"]]):
            op,a = n["op"],n["args"]
            need(op in OPS and n["version"]==OPS[op]["version"],"UnknownRequiredOp")
            need(OPS[op]["terminator"]==(i==len(block["operations"])),"BadTerminator")
            result = "Unit"
            if op in ("u32.mul.checked","u8.add.checked","u8.mul.checked","u8.sub.checked"):
                t = "U32" if op.startswith("u32") else "U8"
                need(all(value(x)==t for x in a),"TypeMismatch")
                result = {"result":OPS[op]["result"]}
            elif op == "stack.place":
                result = {"place":a[0]}
            elif op == "move":
                result = value(a[0])
                moved.add(a[0]["node"])
            elif op in ("ref.load","ref.store"):
                t = value(a[0])
                need(isinstance(t,dict) and ("ref" in t or "place" in t),"TypeMismatch")
                if op == "ref.load":
                    if "ref" in t:
                        need({"kind":"Read","region":t["region"]} in effects,"MissingRead")
                    result = t.get("to",t.get("place"))
                else:
                    need("place" in t or t["ref"]=="write","IllegalWrite")
                    need(value(a[1]) == t.get("to",t.get("place")),"TypeMismatch")
                    if "ref" in t:
                        need({"kind":"Write","region":t["region"]} in effects,"EffectMismatch")
            elif op == "call":
                im = unique(module["imports"]).get(a[0]["binding"])
                need(im is not None,"MissingImport")
                provider = mods.get(im["provider"])
                need(provider is not None,"MissingTarget")
                ex = next((e for e in provider["exports"] if (e["view"],e["id"])==(im["view"],im["slot"])),None)
                need(ex is not None,"ClosedExport")
                need(im["expected"]=={"module":provider["id"],"def":ex["target"]},"MissingTarget")
                callee = unique(provider["definitions"])[ex["target"]]
                need(callee["visibility"]=="public","PrivateAccess")
                sig = callee["body"]["contract"]
                subs = {r["formal"]:r["actual"] for r in a[1]}
                def mapped(t):
                    if isinstance(t,dict) and "region" in t:
                        return dict(t,region=subs[t["region"]])
                    return t
                need([value(x) for x in a[2]]==[mapped(x["type"]) for x in sig["parameters"]],"TypeMismatch")
                for effect in sig["effects"]:
                    need(mapped(effect) in effects,"MissingRead" if effect["kind"]=="Read" else "EffectMismatch")
                result = sig["result"]
            elif op=="port.emit034":
                need(value(a[0])=={"result":"U8.Overflow"},"TypeMismatch")
                need({"kind":"Emit","port":"stdout"} in effects,"EffectMismatch")
            elif op=="matchResult":
                form = FORMS[value(a[0])["result"]]
                tags = [x["tag"] for x in a[1]]
                need(sorted(tags)==sorted(["Ok"]+form["errors"]),"IncompleteMatch")
                for case in a[1]:
                    edge = case["edge"]
                    need(edge["target"] in blocks,"BadTarget")
                    types_in = ([form["payload"]] if case["tag"]=="Ok" else [])+[value(x) for x in edge["args"]]
                    need(types_in == [p["type"] for p in blocks[edge["target"]]["parameters"]],"TypeMismatch")
            elif op=="result.propagate":
                incoming = FORMS[value(a[0])["result"]]
                outgoing = FORMS[contract["result"]["result"]]
                need(sorted(z["from"] for z in a[2])==sorted(incoming["errors"]) and
                     all(z["to"] in outgoing["errors"] for z in a[2]),"IncompleteMatch")
                need(a[1]["target"] in blocks,"BadTarget")
                types_in = [incoming["payload"]]+[value(x) for x in a[1]["args"]]
                need(types_in==[p["type"] for p in blocks[a[1]["target"]]["parameters"]],"TypeMismatch")
            elif op=="result.ok":
                need(a[0] in FORMS and value(a[1])==FORMS[a[0]]["payload"],"TypeMismatch")
                result={"result":a[0]}
            elif op=="return":
                need(value(a[0])==contract["result"],"TypeMismatch")
            elif op=="return.unit":
                need(contract["result"]=="Unit","TypeMismatch")
            else:
                raise AssertionError("No fixture inspection rule for "+op)
            types[n["id"]] = result


def inspect(raw, sealed=True):
    need(raw["project"]["modules"]=="Mod/1","UnsupportedProfile")
    mods = unique(raw["modules"])
    for m in raw["modules"]:
        for d in unique(m["definitions"]).values():
            if d["kind"]=="function":
                check_function(m,d,mods)
    for m in mods.values():
        for imp in m["imports"]:
            need(imp["interface"]==digest("interface",public_view(mods[imp["provider"]],imp["view"],raw["project"]["id"])),"ContractMismatch")
    need(VALIDATOR.is_valid(raw),"Schema")
    if sealed:
        snap,rev = raw["snapshot"],raw["revision"]
        need(snap["project"]==digest("record",{"kind":"project","value":raw["project"]}),"Integrity")
        need({r["id"]:r["hash"] for r in snap["records"]}==
             {k:module_hash(raw["project"]["id"],m) for k,m in mods.items()},"Integrity")
        need(rev["root"]==digest("root",snap) and raw["revisionID"]==digest("revision",rev),"Integrity")


def negative(case):
    base = case["base"]
    patch = case["input"]
    if base=="literal-context":
        witness=patch["value"]
        candidates=[t for t in witness["candidateTypes"] if 0<=int(witness["spelling"])<2**int(t[1:])]
        need(len(candidates)==1,"AmbiguousLiteral")
    elif base=="raw":
        decode(patch["value"].encode())
    elif base=="legacy":
        path = ROOT/"fixtures/legacy034"
        manifest = data("fixtures/legacy034/manifest.json")
        apply_patch(manifest,patch)
        raw = encode(manifest)
        adapt(raw,path,sha(raw))
    elif base=="observation":
        v=patch["value"]
        need(v["observed"]==data("oracle/u8.json")[v["n"]]["expected"],"ObservationMismatch")
    else:
        v=data("fixtures/positive/"+base+".json")
        apply_patch(v,patch)
        inspect(v,sealed=False)
