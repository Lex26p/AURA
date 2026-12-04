"""Merge OBS-01 per-interpreter counters and Linux observation into one run."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path


STAGES = ("readCJ1", "decode", "modules", "graphs", "semantic", "types",
          "ownership", "effects", "generics", "sir", "carrier", "oir", "mir",
          "backend", "assembler", "linker", "consistency", "publication")
COUNTERS = ("fullSectionSlices", "fullSectionSliceBytes", "comparedInstructions",
            "comparedInstructionBytes", "functionIndexes", "functionIndexInserts",
            "branchIndexes", "branchMembershipComparisons", "branchIndexInserts",
            "checkedEdges", "checkedOperations", "branchLookups", "magicProbeReadBytes",
            "magicFullBuffers", "definitionsAnalyzed", "definitionsReused")


def summarize(directory):
    records=[json.loads(p.read_bytes()) for p in sorted(directory.glob("python-*.json"))]
    if not records:
        raise ValueError("no Python observations in "+str(directory))
    kernel=json.loads((directory/"kernel.json").read_bytes())
    stages,counts,calls,nested=Counter(),Counter(),Counter(),Counter()
    for row in records:
        stages.update(row["stageNs"])
        calls.update(row["calls"])
        counts.update(row["counts"])
        nested.update(row["nestedNs"])
    # Python holds a synchronous wait around the C toolchain. It includes
    # assembler processes launched by gcc. Remove their measured lifetimes
    # before attributing the remainder to compiler driver/toolchain overhead.
    stages["assembler"]=kernel["gnuAsLifetimeNs"]
    stages["linker"]=kernel["gnuLdLifetimeNs"]
    native=stages["assembler"]+stages["linker"]
    if native > stages["toolchain"]:
        raise ValueError("external tool lifetimes exceed instrumented waits")
    stages["toolchain"]-=native
    delegated=stages.pop("childWait",0)
    return {"format":"AURA.O2.Observation/1","stageExclusiveNs":{s:stages[s] for s in STAGES},
            "driverAndOtherNs":stages["driver"],"otherToolchainNs":stages["toolchain"],
            "excludedDelegatedWaitNs":delegated,"stageCalls":dict(calls),
            "nestedIntervalNs":dict(nested),"counts":{k:counts[k] for k in COUNTERS},
            "kernel":kernel,"pythonHosts":dict(Counter(r["entry"] for r in records))}


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("directory",type=Path)
    print(json.dumps(summarize(parser.parse_args().directory),sort_keys=True))
