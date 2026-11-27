"""Record the implemented compiler and validator before independent holdout authorship."""
from datetime import datetime,timezone
from pathlib import Path
from w6.common import ROOT,need,sha,wire,parse
from w6.evidence import publish
from w6.provenance import trust
from .runner import HERE

PRODUCTION=("runner.py","cli.py","aura","oracle.py","store.py","store_cli.py")


def current():
    return {**{p:sha((HERE/p).read_bytes()) for p in PRODUCTION},
            **{p:sha((ROOT/p).read_bytes()) for p in ("manifests/baseline.json","w4/manifest.json","w5/manifest.json","w6/manifest.json")}}


def check():
    proof=parse((HERE/"results/freeze.json").read_bytes())
    need(current()==proof["components"],"FreezeChanged","production files")
    return proof


def record():
    previous=None
    path=HERE/"results/freeze.json"
    if path.exists():
        previous=parse(path.read_bytes())
        if previous["components"]==current():
            return check()
        publish(HERE/"results/freezes"/(previous["freezeID"][7:]+".json"),previous)
    value={"format":"AURA.Core0.Freeze/1","components":current(),"baseline":trust(),"utc":datetime.now(timezone.utc).isoformat()}
    if previous:
        value["supersedes"]=previous["freezeID"]
    value["freezeID"]=sha(wire(value))
    publish(HERE/"results/freeze.json",value)
    return value


if __name__=="__main__":
    print(record()["freezeID"])

