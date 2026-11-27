"""Data-only adapter for the sealed №034 native profile. See docs/W1.md."""
import argparse
import json
import re
import sys
from pathlib import Path

from cj1 import decode, digest, encode, need, package, public_view, sha


def fields(obj, keys):
    need(isinstance(obj, dict) and set(obj) == set(keys.split()), "LegacyShape")


def adapt(manifest_bytes, folder, expected_manifest):
    try:
        return _adapt(manifest_bytes, folder, expected_manifest)
    except (KeyError, TypeError, IndexError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("LegacyShape") from error


def _adapt(manifest_bytes, folder, expected_manifest):
    need(sha(manifest_bytes) == expected_manifest, "Integrity")
    m = decode(manifest_bytes)
    if "entry" in m and "modules" in m:
        raise ValueError("HistoricalOnly")
    fields(m, "version profile file artifact schema source")
    need(type(m["version"]) is int and type(m["schema"]) is int and m["version"] == 1 and m["profile"] == "034.native/canonical-1" and m["schema"] == 1,
         "UnsupportedSchema")
    need(m["file"] == "canon.json", "LegacyShape")
    file = folder / "canon.json"
    need(not file.is_symlink() and file.stat().st_size <= 16777216, "ResourceLimit")
    raw = file.read_bytes()
    need(sha(raw) == m["artifact"], "Integrity")
    src = decode(raw)
    fields(src, "modules schema")
    need(type(src["schema"]) is int and src["schema"] == 1, "UnsupportedSchema")
    ids = [x["id"] for x in src["modules"]]
    need(len(ids) == len(set(ids)), "DuplicateID")
    need(set(ids) == {"app", "math"}, "LegacyShape")
    ref = {"ref":"read","region":"r","to":"U8"}
    result = {"result":"U8.Overflow"}
    modules = {}
    for module in src["modules"]:
        fields(module,"id imports exports fn")
        mid, f = module["id"], module["fn"]
        fields(f, "id param out upper body")
        did = f["id"]
        need(did == {"math":"math.bump","app":"app.sample"}[mid] and module["exports"] == [did], "ClosedExport")
        imports = [] if mid == "math" else ["math.bump"]
        need(module["imports"] == imports, "MissingImport")
        need(f["param"] == ["p","Ref<r,read,U8>"] and f["out"] ==
             ("Result<U8,Overflow>" if mid == "math" else "Unit"), "TypeMismatch")
        eff = {"Read(r)":{"kind":"Read","region":"r"},"Emit(stdout)":{"kind":"Emit","port":"stdout"}}
        need(len(set(f["upper"])) == len(f["upper"]) and set(f["upper"]) ==
             ({"Read(r)"} if mid == "math" else set(eff)), "EffectMismatch")
        contract = {"parameters":[{"id":"p","type":ref}],"regions":["r"],"effects":[eff[x] for x in f["upper"]],
                    "requires":[],"ensures":[],"result":result if mid == "math" else "Unit"}
        body = f["body"]
        expected = ["load","add.checked","return"] if mid == "math" else ["call","emit","return.unit"]
        need([n[1] for n in body] == expected, "LegacyShape")
        seen, nodes = {}, []
        def arg(key):
            need(isinstance(key,str) and key in seen, "MissingTarget")
            return {"node":key,"slot":0}
        for oid, old, *args in body:
            need(isinstance(oid,str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}",oid),"LegacyShape")
            need(oid != "p" and oid not in seen, "DuplicateID")
            if old == "load":
                need(args == ["p"], "TypeMismatch")
                op, values = "ref.load", [{"param":"p"}]
            elif old == "add.checked":
                need(len(args)==2 and type(args[1]) is int and 0 <= args[1] <= 255, "LiteralOutOfRange")
                need(seen.get(args[0]) == "load", "TypeMismatch")
                op, values = "u8.add.checked", [arg(args[0]),{"u8":args[1]}]
            elif old == "call":
                need(args == ["math.bump","p"], "MissingImport")
                op, values = "call", [{"binding":"i0"},[{"formal":"r","actual":"r"}],[{"param":"p"}]]
            elif old in ("return","emit"):
                need(len(args)==1 and seen.get(args[0]) == ("add.checked" if old=="return" else "call"), "TypeMismatch")
                op, values = ("return" if old=="return" else "port.emit034"), [arg(args[0])]
            else:
                need(not args,"LegacyShape")
                op, values = "return.unit", []
            seen[oid] = old
            nodes.append({"id":oid,"op":op,"version":1,"args":values})
        function = {"id":did,"kind":"function","visibility":"public","name":did,
                    "body":{"contract":contract,"entry":"entry","blocks":[{"id":"entry","parameters":[],
                             "operations":nodes[:-1],"terminator":nodes[-1]}]}}
        modules[mid] = {"id":mid,"imports":[],"definitions":[function],"exports":[{"id":did,"view":"public","target":did}]}
    modules["app"]["imports"].append({"id":"i0","provider":"math","view":"public","slot":"math.bump",
        "expected":{"module":"math","def":"math.bump"},"interface":digest("interface",public_view(modules["math"],"public","bootstrap"))})
    project = {"id":"bootstrap","schema":1,"profile":"Core0","modules":"Mod/1","cj1":1,"operations":1,
               "numeric":1,"codecs":1,"platform":"linux-x64/1","entry":{"module":"app","def":"app.sample"},"ports":["stdout034/1"]}
    record = package(project,list(modules.values()))
    provenance = {"adapter":"034.native/1","manifest":expected_manifest,"artifact":m["artifact"],"revision":record["revisionID"]}
    return encode(record), provenance


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest",type=Path)
    parser.add_argument("--expected-manifest",required=True)
    args = parser.parse_args()
    try:
        payload, provenance = adapt(args.manifest.read_bytes(),args.manifest.parent,args.expected_manifest)
    except (ValueError, OSError) as error:
        print(json.dumps({"stage":"legacy034","diagnostic":str(error)}),file=sys.stderr)
        sys.exit(1)
    print(json.dumps(provenance),file=sys.stderr)
    sys.stdout.buffer.write(payload)
