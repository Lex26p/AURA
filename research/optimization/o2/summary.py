"""Print the O2 measurement summary from captured JSON, without running a build."""
import argparse
import json
from pathlib import Path
from statistics import median


EVIDENCE = Path(__file__).resolve().parents[3]/"evidence/optimization"
VARIANTS = ("base", "cc05", "cc01", "cc02", "all")
MEASURES = {"wallS":("wallNs",10**9), "cpuS":("cpuUs",10**6),
            "groupRssPeakSampleMiB":("rssPeakSampleBytes",2**20),
            "cgroupMemoryPeakMiB":("cgroupMemoryPeakBytes",2**20)}


def measurements(row):
    return {name:round(row["metrics"][key]/scale,6) for name,(key,scale) in MEASURES.items()}


def diff(timed, before, after):
    if before not in timed or after not in timed:
        return None
    return {"before":before,"after":after,
            **{k:round(timed[after][k]-timed[before][k],6) for k in MEASURES}}


def scenario(load, case):
    timed = {}
    profiled = {}
    products = {}
    reference = None
    labels = ["base-initial-"+mode for mode in ("cold","warm","repeat")]
    labels += ["base-paired-repeat", *(v+"-paired-"+mode for v in VARIANTS[1:] for mode in ("cold","warm")),
               "all-paired-repeat", "base-profile-cold", *(v+"-paired-trace-cold" for v in VARIANTS[1:])]
    for label in labels:
        row = load("o2/"+label+"-"+case+".json")
        if row is None:
            continue
        assert label == "-".join(row[k] for k in ("variant","block","mode")) and row["case"] == case
        identity = [row["elf"], row["machine"], row["sourceFiles"], row["observed"]["words"]]
        if reference is None:
            reference = identity
        assert identity == reference, ("different input or output",case,label)
        key = row["variant"]
        assert products.setdefault(key,row["buildID"]) == row["buildID"], (case,key,label)
        profile = label=="base-profile-cold" or label.endswith("-trace-cold")
        assert row["instrumented"] == profile
        if profile:
            trace = row["trace"]
            profiled[key] = {"count":trace["counts"],"kernel":trace["kernel"],
                             "exclusiveMs":{k:round(v/10**6,3) for k,v in trace["stageExclusiveNs"].items()},
                             "nestedMs":{k:round(v/10**6,3) for k,v in trace["nestedIntervalNs"].items()},
                             "driverAndOtherMs":round(trace["driverAndOtherNs"]/10**6,3),
                             "otherToolchainMs":round(trace["otherToolchainNs"]/10**6,3)}
        else:
            timed[label] = measurements(row)

    def ref(variant,mode):
        block = "initial" if variant == "base" and mode != "repeat" else "paired"
        return f"{variant}-{block}-{mode}"

    comparisons = {}
    for prev,cur in zip(VARIANTS,VARIANTS[1:]):
        comparisons[cur] = {m:diff(timed,ref(prev,m),ref(cur,m)) for m in ("cold","warm")}
    end_to_end = {m:diff(timed,ref("base",m),ref("all",m)) for m in ("cold","warm","repeat")}
    return {"samples":timed, "buildID":products, "profiles":profiled, "adjacentDeltas":comparisons,
            "allMinusBase":end_to_end, "sameVersionWarmPairs":[
                diff(timed,"base-initial-warm","base-initial-repeat"),
                diff(timed,"base-initial-repeat","base-paired-repeat"),
                diff(timed,"all-paired-warm","all-paired-repeat")]}


def backend(row):
    runs = row["emission"]
    r16 = [v for k,v in runs.items() if k.startswith("r16-products/")]
    io = row["elfIO"]
    guards = {k:{"decision":v["status"],"opens":v["opens"],"magicReadBytes":v["ops"][0][0][2],
                 "totalLogicalBytes":v["logicalBytes"], **({"tracedPeakBytes":v["pythonPeakBytes"]}
                 if "pythonPeakBytes" in v else {})} for k,v in io["guards"].items()}
    return {"cc01":{"r16FunctionCount":sum(v["functions"] for v in r16),
                    "r16IndexBuilds":sum(v["builds"] for v in r16),
                    "r16IndexInsertions":sum(v["insertions"] for v in r16),
                    "r16EmissionMs":round(sum(v["emissionNs"] for v in r16)/10**6,3),
                    "cases":len(runs)},
            "cc02":{"imageBytes":io["imageBytes"],"guards":guards,
                    "replacedAfterPrefix":io["replacementAfterPrefix"]["publication"],
                    "replacedAfterHash":io["replacementAfterHash"],"replacedAtCopy":io["replacementDuringCopy"]}}


def machine(row):
    result = {}
    for version in ("baseline","candidate"):
        data = row["results"][version]
        runs = [r for r in row["warmUninstrumented"] if r["variant"] == version]
        times = {}
        for key in ("readMachineNs","verifyNs"):
            ms = [r[key]/10**6 for r in runs]
            times[key[:-2]+"Ms"] = {k:round(f(ms),3) for k,f in (("min",min),("median",median),("max",max))}
        result[version] = {"counts":data["counts"],"refusals":data["rejected"],"warmTimings":times}
    return result


def summarize(root, available):
    missing = []
    def load(relative):
        path = root/relative
        if available and not path.is_file():
            missing.append(relative)
            return None
        return json.loads(path.read_bytes())

    cases = {key:scenario(load,key) for key in ("A","B")}
    io = {}
    for label in ("before","after"):
        row = load(f"o2-backend-{label}.json")
        if row:
            io[label] = backend(row)
    native = load("o2-machine.json")
    return {"format":"AURA.O2.MeasurementSummary/1","delta":"after minus before",
            "scenarios":cases,"cc01cc02":io,"cc04cc05":machine(native) if native else None,"missing":missing}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence",type=Path,default=EVIDENCE)
    parser.add_argument("--available",action="store_true",help="report missing samples during an unfinished series")
    args = parser.parse_args()
    print(json.dumps(summarize(args.evidence,args.available),indent=2,sort_keys=True))
