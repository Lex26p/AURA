"""Read an owner-pinned corpus of exact, independently compared native W1 handoffs."""
import json
from pathlib import Path

from native.stage1.wide_front import ROOT
from w1.frontend import Result
from w1.wire import cj1
from w5.support import bounded, sha, wire


def tool_id(directory):
    directory = Path(directory)
    seal = {name:sha(bounded(directory/name)) for name in ("component.json","profile.json","frontend.so")}
    seal["adapter"] = sha(bounded(ROOT/"native/stage1/wide_front.py"))
    return sha(wire(seal))


def load_checked(directory, tool, raw, index_hash):
    directory = Path(directory)
    index = bounded(directory/"corpus.json")
    if sha(index) != index_hash:
        raise ValueError("Stage 0 frontend index changed after selection")
    return read_handoff(directory,tool,raw,index)


def read_handoff(directory, tool, raw, index):
    catalog = json.loads(index)
    key, producer = sha(raw), tool_id(tool)
    if catalog["format"] != "AURA.Stage0FrontendCorpus/1" or catalog["tool"] != producer:
        raise ValueError("Stage 0 frontend tool identity")
    content = bounded(directory/(key[7:]+".json"))
    receipt = sha(content)
    if catalog["receipts"].get(key) != receipt:
        raise ValueError("Stage 0 frontend receipt outside the selected corpus")
    meta = json.loads(content)
    exported = bounded(directory/(key[7:]+".front"))
    observed = sha(exported)
    if (meta["source"],meta["tool"],meta["frontend"],meta["reference"]) != (key,producer,observed,observed):
        raise ValueError("Stage 0 frontend result identity")
    obj = json.loads(exported)
    package, = obj["packages"]
    if (obj["version"]!=1 or obj["status"]!="StructurallyValid" or cj1.wire(package)!=raw
            or (obj["revision"],obj["root"],obj["project"],obj["generation"]) !=
               (package["revisionID"],package["revision"]["root"],package["project"]["id"],0)
            or (obj["revision"],obj["root"]) != (meta["revision"],meta["root"])):
        raise ValueError("Stage 0 frontend immutable W1 handoff")
    result = Result(obj["revision"],obj["root"],0,obj["project"],exported)
    return result, {"receipt":receipt,"source":key,"frontend":observed,"revision":result.revision,
                    "root":result.root,"tool":producer,"index":sha(index)}
