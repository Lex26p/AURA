"""Approved W0 wire contracts and W1 diagnostic boundary."""
import json
import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from functools import cache

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import cj1
import legacy034

BASELINE = "sha256:038c22fcf16d3d2b4e3bb29b6d963d071a28775019beb2e344370fec4aaf3686"
SCHEMA = cj1.data("schemas/core0.json")
OPS = cj1.OPS
FORMS = {f["id"]: f for f in cj1.data("catalog/results.json")["forms"]}
HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")
VERSIONS = {"schema":1, "cj1":1, "operations":1, "numeric":1, "codecs":1}
LIMIT = cj1.PROFILE


@dataclass(frozen=True, slots=True)
class Where:
    revision: str | None = None
    module: str | None = None
    definition: str | None = None
    node: str | None = None
    field: str = ""
    route: tuple = ()

    def at(self, *parts, **ids):
        path = "".join("/" + str(p).replace("~","~0").replace("/","~1") for p in parts)
        return replace(self, field=self.field+path, **ids)


class Failure(Exception):
    def __init__(self, code, stage, where, reason, expected=None, actual=None):
        def brief(x):
            if isinstance(x, (dict,list)) and len(str(x)) > 360:
                return {"kind":type(x).__name__, "count":len(x)}
            return x[:256] if isinstance(x,str) else x
        self.item = {"version":1,"stage":stage,"revision":where.revision,"module":where.module,
                     "definition":where.definition,"node":where.node,"field":where.field or None,
                     "route":list(where.route),"code":code,"rule":reason,"expected":brief(expected),
                     "actual":brief(actual)}
        super().__init__(code)

    def report(self):
        return {"status":"Rejected","severity":"error","reason":self.item["rule"],"diagnostic":self.item}


def require(ok, code, stage, where, rule, expected=None, actual=None):
    if not ok:
        raise Failure(code,stage,where,rule,expected,actual)


# Bound allocations before the low-level JSON decoder constructs Python containers.
_MARK = re.compile(br'[][{}",]')
_QUOTE = re.compile(br'["\\\\]')


def bound_tokens(raw,where):
    counts=[]
    offset=0
    max_string=LIMIT["maxStringBytes"]
    while match:=_MARK.search(raw,offset):
        token=match[0]
        offset=match.end()
        if token==b'"':
            first=match.start()
            end=min(len(raw),offset+6*max_string+1)
            while mark:=_QUOTE.search(raw,offset,end):
                offset=mark.end()
                if mark[0]==b'"': break
                offset+=1
            else:
                require(end==len(raw),"ResourceLimit","structure",where,"CJ1 string byte budget",max_string)
                raise Failure("InvalidCJ1","structure",where,"unterminated JSON string")
            if offset-first-2>max_string:
                # Only an escaped spelling can still fit. Decode this bounded token alone.
                text=json.loads(raw[first:offset])
                size=len(text.encode("utf8"))
                require(size<=max_string,"ResourceLimit","structure",where,"CJ1 decoded string bytes",max_string,size)
        elif token in (b"{",b"["):
            counts.append(0)
            require(len(counts)<=LIMIT["maxDepth"],"ResourceLimit","structure",where,"CJ1 depth")
        elif token in (b"}",b"]"):
            if counts: counts.pop()
        elif counts:
            counts[-1]+=1
            require(counts[-1]<LIMIT["maxCollectionItems"],"ResourceLimit","structure",where,"CJ1 collection cardinality")


def decode(raw, where):
    try:
        bound_tokens(raw,where)
        return cj1.decode(raw)
    except (ValueError, RecursionError) as exc:
        msg = str(exc)
        if msg=="DuplicateKey":
            def pairs(items):
                seen=set()
                for key,_ in items:
                    require(key not in seen,"DuplicateKey","structure",where.at(key),"CJ1 §4: repeated object key","unique",key)
                    seen.add(key)
                return dict(items)
            json.loads(raw,object_pairs_hook=pairs,parse_int=lambda _:0)
        code = "ResourceLimit" if msg=="ResourceLimit" or isinstance(exc,RecursionError) else "InvalidCJ1"
        raise Failure(code,"structure",where,"CJ1 §4: UTF-8, integers, scalar strings and limits","CJ1/1",msg) from exc


def at_path(base, obj, path):
    ctx=base
    for part in path:
        if isinstance(obj,dict):
            if "op" in obj and isinstance(obj.get("id"),str):
                ctx=replace(ctx,node=obj["id"])
            elif obj.get("kind") in ("function","static","record","enum"):
                ctx=replace(ctx,definition=obj.get("id"))
            elif "definitions" in obj and isinstance(obj.get("id"),str):
                ctx=replace(ctx,module=obj["id"])
        ctx=ctx.at(part)
        try:
            obj=obj[part]
        except (TypeError,IndexError,KeyError):
            break
    return ctx


@cache
def validator(kind):
    return Draft202012Validator({"$defs":SCHEMA["$defs"],"$ref":"#/$defs/"+kind})


def shape(kind, obj, ctx):
    try:
        err=next(validator(kind).iter_errors(obj),None)
    except RecursionError as exc:
        raise Failure("ResourceLimit","structure",ctx,"schema validation nesting budget") from exc
    if err:
        # A registered typed literal has a more precise diagnostic than a failed union.
        todo=[(obj,())] if kind=="Module" else []
        while todo:
            part,path=todo.pop()
            if isinstance(part,dict):
                if set(part)=={"u8"} and type(part["u8"]) is int and not 0<=part["u8"]<=255:
                    raise Failure("LiteralOutOfRange","structure",at_path(ctx,obj,path+("u8",)),"Core0 U8 literal","0..255",part["u8"])
                todo.extend((v,path+(k,)) for k,v in part.items())
            elif isinstance(part,list):
                todo.extend((v,path+(i,)) for i,v in enumerate(part))
        # Walk the matching tagged variant instead of reporting an enclosing oneOf.
        while err.context:
            children=err.context
            if isinstance(err.instance,dict) and isinstance(err.schema,dict) and "oneOf" in err.schema:
                branches=err.schema["oneOf"]
                preferred=[i for i,b in enumerate(branches)
                           if isinstance(b,dict) and b.get("properties",{}).get("kind",{}).get("const")==err.instance.get("kind")
                           and "kind" in err.instance]
                matched=[c for c in children if c.schema_path and c.schema_path[0] in preferred]
                if matched: children=matched
            err=max(children,key=lambda e:len(e.absolute_path))
        place=at_path(ctx,obj,err.absolute_path)
        raise Failure("Schema","structure",place,"Core0/1 "+kind+" / "+str(err.validator),err.validator_value,err.instance)


def preflight(kind, obj, ctx):
    if not isinstance(obj,dict): return
    if kind=="Project":
        for k,expected in {**VERSIONS,"profile":"Core0","modules":"Mod/1","platform":"linux-x64/1"}.items():
            if k in obj:
                code="UnsupportedSchema" if k in VERSIONS else "UnsupportedProfile"
                require(type(obj[k]) is type(expected) and obj[k]==expected,code,"open",ctx.at(k),
                        "Core0/Mod/1 pinned profile",expected,obj[k])
    if kind=="Module":
        def rows(x): return x if isinstance(x,list) else []
        for i,f in enumerate(rows(obj.get("definitions"))):
            if not isinstance(f,dict) or not isinstance(f.get("body"),dict): continue
            loc=ctx.at("definitions",i,definition=f.get("id") if isinstance(f.get("id"),str) else None)
            for j,b in enumerate(rows(f["body"].get("blocks"))):
                if not isinstance(b,dict): continue
                nodes=[(n,("operations",k)) for k,n in enumerate(rows(b.get("operations")))]
                nodes.append((b.get("terminator"),("terminator",)))
                for n,key in nodes:
                    if not isinstance(n,dict) or not isinstance(n.get("op"),str): continue
                    place=loc.at("body","blocks",j,*key,node=n.get("id") if isinstance(n.get("id"),str) else None)
                    op=OPS.get(n["op"])
                    require(op is not None,"UnknownRequiredOp","structure",place.at("op"),"Core0.Op/1", "registered OpID",n["op"])
                    if "version" in n:
                        require(type(n["version"]) is int and n["version"]==op["version"],"UnknownRequiredOp","structure",
                                place.at("version"),"Core0.Op/1",op["version"],n["version"])


def canonical(obj, ctx):
    try:
        return cj1.encode(obj)
    except (ValueError,TypeError,IndexError,KeyError,RecursionError) as exc:
        code=str(exc) if str(exc) in ("DuplicateID","ResourceLimit") else "InvalidCJ1"
        raise Failure(code,"structure",ctx,"CJ1/1 canonical sets, keys and bounds",None,str(exc)) from exc


def hashed(tag,obj):
    return cj1.sha(("aura:"+tag+":1\0").encode("ascii")+canonical(obj,Where()))


def same_digest(expected,actual,ctx,rule,code="Integrity"):
    require(expected==actual,code,"integrity",ctx,rule,expected,actual)


def verify_baseline():
    path=ROOT/"manifests/baseline.json"
    raw=path.read_bytes()
    same_digest(BASELINE,cj1.sha(raw),Where(),"official W0 baseline")
    files=json.loads(raw)["files"]
    for name,digest in files.items():
        same_digest(digest,cj1.sha((ROOT/name).read_bytes()),Where().at(name),"W0 sealed file")
    return len(files)
