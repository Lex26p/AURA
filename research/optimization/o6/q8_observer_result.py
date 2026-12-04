"""Aggregate O6 diagnostic counters; retain separate clocks for nested operations."""
from collections import Counter
import json

from observe import summarize as o2_summary


def summarize(directory):
    result=o2_summary(directory)
    counters=Counter()
    spans=Counter()
    files=Counter()
    for path in directory.glob("o6-*.json"):
        record=json.loads(path.read_bytes())
        counters.update(record["counts"])
        spans.update(record["inclusiveNs"])
        files.update(record["cj1ReadBytes"])
    result["q8"]={"counts":dict(counters),"inclusiveNs":dict(spans),"uniqueCJ1":len(files),
                  "cj1Bytes":sum(files.values()),"cj1Names":sorted(set(k.rsplit("/",1)[-1] for k in files))}
    return result
