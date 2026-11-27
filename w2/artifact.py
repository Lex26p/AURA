"""SIR/1 wire boundary. Trusted input identity belongs to the caller."""
import hashlib
import json
import os
from dataclasses import dataclass

from w1.wire import Failure, Where, LIMIT, bound_tokens, cj1

FORMAT="AURA.SIR/1"
DEFAULT_BUDGET=100_000
STACK_LIMIT=cj1.data("platform/linux-x64.json")["limits"]["maxStackPathBytes"]


def bytes_of(value):
    return cj1.wire(value)


def sir_hash(sir):
    body={k:v for k,v in sir.items() if k!="sirHash"}
    return "sha256:"+hashlib.sha256(b"aura:sir:1\0"+bytes_of(body)).hexdigest()


def read_sir(path):
    with open(path,"rb") as stream:
        maximum=LIMIT["maxClosureBytes"]
        if os.fstat(stream.fileno()).st_size>maximum:
            raise Failure("ResourceLimit","validation",Where(),"maximum SIR/1 input bytes",maximum)
        raw=stream.read(maximum+1)
    if len(raw)>maximum:
        raise Failure("ResourceLimit","validation",Where(),"maximum SIR/1 input bytes",maximum)
    try:
        bound_tokens(raw,Where())
        # Core0's ASCII record-key restriction does not apply to derived ID-indexed maps.
        value=json.loads(raw.decode("utf8"),object_pairs_hook=cj1.object_pairs,parse_int=cj1.integer,
                         parse_float=cj1.bad_number,parse_constant=cj1.bad_number)
        if not isinstance(value,dict) or bytes_of(value)!=raw:
            raise ValueError("expected canonical SIR object")
    except (ValueError,RecursionError,TypeError) as exc:
        raise Failure("InvalidSIR","validation",Where(),"SIR/1 canonical UTF-8 object",None,str(exc)) from exc
    return value


@dataclass(frozen=True,slots=True)
class SemanticResult:
    revision: str
    root: str
    sir_hash: str
    _payload: bytes

    def model(self):
        return json.loads(self._payload)

    def export_result(self):
        return self._payload


def source_origin(rev,key,block,node):
    return {"project":key[0],"revision":rev,"module":key[1],"definition":key[2],"block":block,
            "node":node["id"],"op":node["op"],"version":node["version"]}


def effect_key(effect):
    return effect["kind"],effect.get("region",effect.get("port"))


def effect_set(effects):
    return {effect_key(e) for e in effects}


def effect_list(facts):
    return [{"kind":kind,("port" if kind=="Emit" else "region"):arg} for kind,arg in sorted(facts)]


def instantiated(effects,node,judgement):
    names={r["formal"]:r["actual"] for r in node["args"][1]}
    names.update(judgement.get("regionMap",{}))
    result=set()
    for kind,arg in effects:
        if kind in ("Read","Write"):
            arg=names[arg]
            if arg.startswith("@"): continue
        result.add((kind,arg))
    return result
