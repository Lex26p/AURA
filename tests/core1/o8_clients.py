"""Replay selected R19 clients with the O7 producer and check the Q4 distribution."""
import argparse
from pathlib import Path
from statistics import median
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, check, digest
from r16_suite import EVIDENCE, ROOT, cli, load, run_words, sha
from r19_delivery import checksums
from r19_recursive import observe
from o7_delivery import DIST, MANIFEST, check_child, restore
from symbols import frames, stack


DEST = ROOT / "evidence/optimization"


def product(source, target, historic, build_args=(), verify_args=()):
    target.parent.mkdir(parents=True, exist_ok=True)
    build = cli("build", source, "--output", target, *build_args)
    verified = cli("verify", target, "--source", source, "--build-id", build["buildID"], *verify_args)
    image = sha(target)
    manifest = load(Path(str(target) + ".manifest.json"))
    check(verified["artifactHash"] == build["artifactHash"] == historic["elf"] == image, str(target))
    check(manifest["sourceFiles"] == historic["sourceFiles"] and manifest["abi"] == historic["abi"],
          "comparable source and ABI")
    return {"historicalELF": historic["elf"], "elf": image, "bytes": target.stat().st_size,
            "historicalBuildID": historic["buildID"], "buildID": build["buildID"],
            "verifyRoot": verified["root"], "status": verified["status"], "abi": manifest["abi"]}


def foreign(work, historical):
    row = historical["Q5"]
    with ZipFile(EVIDENCE / row["archive"]) as bundle:
        checksums(bundle)
        for name in ("source.cj1", "provider.json", "provider.o"):
            (work/name).write_bytes(bundle.read("q5/" + name))
    target = work / "q5/program"
    provider_args = ["--ffi-provider", work/"provider.json"]
    evidence = product(work/"source.cj1", target, row, provider_args, provider_args)
    abi = load(EVIDENCE/"r19-abi.json")["Q5"]
    check(sha(work/"provider.o") == abi["foreignObject"], "foreign C object")
    observed = [run_words(target, [item["index"]], 3) for item in abi["actual"]]
    check(observed == [x["actual"] for x in abi["actual"]], "Q5 tagged C round trips")
    refused = observe(target, [2], [], 70)
    return {**evidence, "calls": observed, "bounds": refused, "foreignObject": abi["foreignObject"]}


def modules(work, historical):
    prior = load(EVIDENCE/"r19-modules.json")
    store = work/"store"
    result = {}
    with ZipFile(EVIDENCE/"r19-modules.zip") as bundle:
        checksums(bundle)
        for name in ("values", "alpha", "beta", "alpha-v2"):
            package = work/(name + ".aulib")
            package.write_bytes(bundle.read("packages/" + package.name))
            installed = cli("package", "install", package, "--store", store)
            check(installed["package"] == prior["packages"][name]["pin"], name)
        for version in ("old", "updated"):
            label = "Q7/" + version
            lock = work/(version + ".lock")
            lock.write_bytes(bundle.read("locks/" + lock.name))
            expected = prior["Q7"][version]
            check(sha(lock) == expected["lock"], label + " lock")
            source = ROOT/"examples/libraries/system/client.cj1"
            target = work/label/"program"
            row = product(source, target, historical[label], ["--lock", lock, "--package-store", store])
            identities = load(target.parent/"program.build/module-identity.json")
            sample = identities["definitions"]["type:values.Sample"]["definitionID"]
            observed = run_words(target, [10], 3)
            check(sample == expected["typeID"] and observed == expected["observed"], label)
            result[label] = {**row, "typeID": sample, "lock": sha(lock), "output": observed}
    old, updated = result.values()
    check(old["typeID"] == updated["typeID"] and old["elf"] != updated["elf"] and old["lock"] != updated["lock"],
          "module versions")
    return result


def recursive(work, historical):
    source = ROOT/"examples/memory-regions/tree-project.cj1"
    target = work/"q3/program"
    row = product(source, target, historical["Q3"])
    prior = load(EVIDENCE/"r19-recursive.json")
    plan = load(target.parent/"program.build/semantic-plan.json")
    check(plan["specializations"] == prior["specializations"], "Q3 generic witnesses")
    runs = [observe(target, [2], [3, 12]), observe(target, [5], [], 70), observe(target, [6], [], 70)]
    return {**row, "specializations": plan["specializations"], "runs": runs}


def distribution(work):
    inputs = restore()
    row = inputs["q4"]
    from inputs import OUT
    parent = OUT/"inputs/q4/program"
    with ZipFile(DIST) as bundle:
        checksums(bundle)
        child = bundle.read("q4/program")
        record = check_child(child, row, work)
        check(canonical(record) == bundle.read("q4/parent.json") and record == load(MANIFEST)["distribution"],
              "published distribution")
    target = work/"regenerated"
    study = load(DEST/"o7-symbols.json")
    check(parent.stat().st_size == 1054160 and len(child) == 928792, "Q4 size")
    fdes = frames(parent)
    check(len(fdes) == 1268 and frames(target) == fdes, "unwind")
    (work/"input").write_bytes(struct.pack("<9Q", 1, *range(1, 9)))
    traced = stack(target, parent, study["squareWorker"], work)
    check(traced == study["backtraces"]["parent"], "parent symbolization")
    history = load(DEST/"o7-distribution-cost.json")
    samples = {"A": [], "B": []}
    for trial in history["timings"]["trials"]:
        if trial["kind"] == "pair":
            for label, sample in zip(trial["order"], trial["samples"], strict=True):
                samples[label].append(sample["maxRssKiB"])
    rss = {key: median(values) for key, values in samples.items()}
    check(history["images"] == {"A": row["elf"], "B": digest(child)} and rss == {"A": 600, "B": 600}, "O7 RSS")
    graph = load(DEST/"o7-reachability.json")["products"]["q4"]
    links = load(DEST/"o7-link.json")["clients"]["q4"]
    check(len(graph["missingClosedPaths"]) == 18 and set(graph["missingClosedPaths"]) == set(links["gc"]["removed"]),
          "uncertain external roots")
    check(links["base"]["elf"] == row["elf"] and not links["base"]["removed"] and len(links["base"]["retained"]) == 30,
          "ordinary Q4 retains all application definitions")
    return {"parent": record, "parentBytes": parent.stat().st_size, "childBytes": len(child), "fdeCount": len(fdes),
            "workerStackWithParent": traced, "historicalPairedRSSKiB": samples, "historicalMedianRSSKiB": rss,
            "unknownOutsideClosedGraph": sorted(graph["missingClosedPaths"]), "normalBodies": 30, "status": "Accepted"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("abi", "modules", "generics", "distribution"))
    case = parser.parse_args().case
    historical = load(EVIDENCE/"r19-build-manifest.json")["products"]
    with TemporaryDirectory(prefix="aura-o8-" + case + "-") as tmp:
        work = Path(tmp)
        if case == "distribution":
            result = distribution(work)
        else:
            result = {"abi": foreign, "modules": modules, "generics": recursive}[case](work, historical)
    path = DEST/("o8-" + case + ".json")
    path.write_bytes(canonical({"case": case, "result": result, "test": sha(Path(__file__))}) + b"\n")
    print("Accepted O8", case, flush=True)


if __name__ == "__main__":
    main()
