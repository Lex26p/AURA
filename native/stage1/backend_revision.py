"""Apply the checked W8.9 canonical block to the pinned W8.7 backend project."""
from copy import deepcopy
import json
from pathlib import Path

from w1.wire import cj1
from w5.support import sha

HERE = Path(__file__).resolve().parent
GUARD = HERE/"dom-null-guard.json"


def derive(raw, parent):
    """Produce the exact descendant CI qualified, including the original parent ID."""
    evidence = HERE.parents[1]/"evidence/bootstrap/w8.7/component.json"
    register = HERE.parents[1]/"manifests/native-backend.json"
    receipt = evidence.read_bytes()
    if sha(receipt)!=json.loads(register.read_bytes())["componentManifestSHA256"]:
        raise ValueError("unregistered parent backend component")
    if sha(raw)!=json.loads(receipt)["source"] or cj1.encode(parent)!=raw:
        raise ValueError("guard applies only to the registered W8.7 backend source")
    mod, = deepcopy(parent["modules"])
    fn, = [row for row in mod["definitions"] if row["id"]=="jLink"]
    changed = fn["body"]
    block = json.loads(GUARD.read_bytes())
    if changed["entry"]!="entry" or any(entry["id"]==block["id"] for entry in changed["blocks"]):
        raise ValueError("jLink guard target differs")
    stop, = [entry for entry in changed["blocks"] if entry["id"]=="return6"]
    if (stop["operations"] or stop["parameters"]
            or (stop["terminator"]["op"], stop["terminator"]["args"])!=("return",[{"u32":0}])):
        raise ValueError("jLink empty result path differs")
    changed["entry"]=block["id"]
    changed["blocks"].append(block)
    version = cj1.package(parent["project"],[mod],change="bound-null-dom-owner",parents=[parent["revisionID"]])
    return cj1.encode(version),version
