"""Replay selected compiler and numeric controls on O7 using the published historical inputs."""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from allocation_package import canonical, check_build_id, digest
from r16_suite import EVIDENCE, ROOT, load, sha
import o2_backend_io
import o2_machine
import o3_compatibility
import o3_delivery
import o3_proof
import r19_numeric


OUT = ROOT / "build/core1/o8/compiler"
REPORT = ROOT / "evidence/optimization"
FINAL = "d82b75bd0c8c652c6b29f5a72e852c2458c00f82"
NUMERIC = ("q1-u64", "q1-f64", "fp")
HISTORICAL = load(EVIDENCE / "r19-build-manifest.json")


def historical_archive(case):
    name = "r19-" + case + "-products.zip"
    path = EVIDENCE / name
    assert sha(path) == HISTORICAL["archives"][name]
    return ZipFile(path)


def numeric(case):
    # The build/verify commands only produce the final side. The R19 side is read from its ZIP.
    r19_numeric.OUT = OUT
    _, final = r19_numeric.qualify(case, False)
    directory = OUT / case
    image = directory / "program"
    old_cases = load(EVIDENCE / "r19-numeric.json")["products"][case]
    assert final["observed"] == old_cases["observed"]
    profile = final["profile"]
    assert final["sourceFiles"] == old_cases["sourceFiles"] and profile == old_cases["profile"]
    leaves = ("program", "program.build/structured.o", "program.build/structured.s")
    with historical_archive(case) as bundle:
        old = {name: digest(bundle.read(case+"/"+name)) for name in leaves}
        parent_raw = bundle.read(case+"/program.manifest.json")
        parent = json.loads(parent_raw)
        check_build_id(parent, b"aura:core1-program:build:1\0")
        assert old["program"] == parent["artifactHash"] == old_cases["elf"]
        assert parent["buildID"] == old_cases["buildID"]
    built = {name: sha(directory/name) for name in leaves}
    assert final["elf"] == final["verified"]["artifactHash"] == built["program"]
    assert final["verified"]["status"] == "Accepted" and not final["verified"]["diagnostics"]
    if case == "q1-u64":
        with ZipFile(REPORT / "o3-products.zip") as bundle:
            for name in leaves:
                assert old[name] == digest(bundle.read("base/q1/"+name))
                assert built[name] == digest(bundle.read("candidate/q1/"+name))
        assert old["program"] != built["program"]
    else:
        assert old == built
    return {"sourceFiles":final["sourceFiles"], "requires":profile, "historical":old, "final":built,
            "historicalBuildID":parent["buildID"], "historicalManifest":digest(parent_raw),
            "finalManifest":sha(directory/"program.manifest.json"), "finalBytes":image.stat().st_size,
            "verified":final["verified"], "observed":final["observed"],
            **{k:final[k] for k in ("typedOccurrences","missingCapability") if k in final}}


def save(case, data):
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / (case+".json")).write_bytes(canonical(data)+b"\n")


def machine():
    archive = EVIDENCE / "r19-g01-products.zip"
    published = load(REPORT / "o2-machine.json")
    assert sha(archive) == published["archive"] == HISTORICAL["archives"][archive.name]
    modules = tuple(sys.modules[n] for n in o2_machine.NAMES)
    with TemporaryDirectory() as tmp, ZipFile(archive) as bundle:
        work = Path(tmp)
        bundle.extractall(work)
        image = work / "physical/program"
        parts = image.parent / "program.build"
        assert sha(image) == published["elf"] and sha(parts/"structured.o") == published["object"]
        plan, sir = (load(parts/name) for name in ("semantic-plan.json","sir.json"))
        result = o2_machine.measured_counts(modules, parts, plan, sir, image)
        faults = work / "negative"
        faults.mkdir()
        result["rejected"] = o2_machine.refusals(modules, parts, plan, sir, image, faults)
        reference = published["results"]["candidate"]
        assert result["counts"] == reference["counts"] and result["rejected"] == reference["rejected"]
        assert all(result["verified"][key] == count for key,count in reference["verified"].items())
        # R16 case 13: remove the effect at one actual source occurrence from the lowering map.
        mapping = load(parts / modules[2].FILES[0])
        effect = next(iter(mapping["effects"]))
        del mapping["effects"][effect]
        result["effectRefusal"] = {"occurrence":effect, "diagnostic":o3_proof.refusal(
            lambda: modules[2].observe(parts,plan,sir,image,mapping), "StageEffectMismatch")}
    before = published["results"]["baseline"]["counts"]
    assert before["fullSliceBytes"] == 861729374 and before["ownerComparisons"] == 66537
    for key in ("rangeBytes", "rangeComparisons", "rangeDigest"):
        assert before[key] == result["counts"][key]
    series = published["warmUninstrumented"]
    return {"current":result, "historicalBaseline":before, "historicalMedianReadMachineMs":{
        version:median(row["readMachineNs"] for row in series if row["variant"] == version)/1e6
        for version in ("baseline","candidate")}}


def observe_index(bundle, client, historical):
    raw = bundle.read(client+"/program.build/semantic-plan.json")
    assert digest(raw) == historical["plan"]
    plan = json.loads(raw)
    backend = o2_backend_io.structured_backend
    assembly = backend.Function.assembly
    definitions = {fn["id"]:fn for fn in plan["functions"]}
    indexes, calls = [], []

    def inspect(emitter):
        calls.append(emitter.fn["id"])
        indexes.append(emitter.functions)
        assert emitter.functions[emitter.fn["id"]] is emitter.fn
        return assembly(emitter)

    with patch.object(backend.Function, "assembly", inspect):
        emitted = backend.encode(plan, {})
    assert sorted(calls) == sorted(definitions)
    table = indexes[0]
    assert all(index is table for index in indexes) and table.keys() == definitions.keys()
    assert all(table[k] is v for k,v in definitions.items())
    assert digest(emitted) == historical["assembly"]
    return table, {"builds":1, "insertions":len(table), "calls":len(calls),
                   "plan":digest(raw), "assembly":digest(emitted)}


def indexes():
    before, after = (load(REPORT/("o2-backend-"+variant+".json"))["emission"]
                     for variant in ("before","after"))
    measured = {}
    tables = []
    # Holding references across passes detects an accidentally reused index even if all IDs match.
    with ZipFile(EVIDENCE/"r16-products.zip") as bundle:
        for client in ("elf","physical","regions","scheduler","virtual"):
            key = "r16-products/" + client
            assert after[key]["plan"] == before[key]["plan"]
            index, measured[key] = observe_index(bundle,client,after[key])
            assert all(index is not prior for prior in tables)
            tables.append(index)
    total = {version:sum(row[key]["insertions"] for key in measured)
             for version,row in (("before",before),("after",after),("live",measured))}
    assert total == {"before":8500,"after":194,"live":194}
    with ZipFile(EVIDENCE/"r19-modules.zip") as bundle:
        old, old_measure = observe_index(bundle, "old", after["r19-modules/old"])
        updated, new_measure = observe_index(bundle, "updated", after["r19-modules/updated"])
        common = sorted(old.keys() & updated.keys())
        assert common and all(old[k] is not updated[k] for k in common)
        assert old is not updated and old_measure["plan"] != new_measure["plan"]
        assert old_measure["assembly"] != new_measure["assembly"]
    with TemporaryDirectory() as tmp:
        io = o2_backend_io.image_cases(Path(tmp))
    good = io["guards"]["valid"]
    assert good["opens"] == 1 and good["ops"][0][0] == ("read",4,4)
    assert good["logicalBytes"] == io["imageBytes"]
    return {"CC01":measured, "insertions":total, "duplicate":o2_backend_io.duplicate_definition(),
            "revisionChange":{"old":old_measure,"updated":new_measure,"commonIDs":common}, "CC02":io}


def direct():
    image = OUT / "q1-u64/program"
    current = load(OUT/"q1-u64.json")
    with TemporaryDirectory() as tmp, historical_archive("q1-u64") as bundle:
        work = Path(tmp)
        bundle.extractall(work)
        prior = work/"q1-u64/program"
        assert sha(prior) == current["historical"]["program"] and sha(image) == current["final"]["program"]
        prior.chmod(0o755)
        prior_observations = r19_numeric.groups(prior, False)
        assert prior_observations == current["observed"]
        results = {"archivedExecution":prior_observations}
        for label, binary in (("historical",prior),("final",image)):
            descriptor = load(binary.parent/"program.build/native-machine.json")["functions"]["encode"]
            asm = o3_delivery.disassembly(binary)
            results[label] = o3_delivery.machine(asm,descriptor["size"])
            results[label]["elfBytes"] = binary.stat().st_size
        faults = work / "negative"
        faults.mkdir()
        results["R16"] = o3_proof.machine_cases(prior,image,faults)
        results["fallback"] = o3_proof.language_cases(o3_proof.cli.DEFAULT,faults,image.parent/"program.build/structured-runtime.o")
    for name,key in (("historical","base"),("final","candidate")):
        published = load(REPORT/"o3-build-manifest.json")["products"][key+"/q1"]
        assert results[name]["elfBytes"] == published["elfBytes"]
        assert all(results[name][k] == v for k,v in published["counts"].items())
    result = load(REPORT / "o3-clients.json")
    probe = result["timings"]["probe"]
    wins = sum(p["runs"]["candidate"]["wallNs"] < p["runs"]["base"]["wallNs"] for p in probe["pairs"])
    results["historicTiming"] = {"groupCalls":result["products"]["candidate"]["q1"]["cases"]["group"]["encodeCalls"],
                                 "probeCalls":probe["derivedCallsPerRun"],"fasterPairs":wins,"pairs":len(probe["pairs"]),
                                 "criterion":result["method"]["criterion"]}
    return results


def direct_patch():
    with TemporaryDirectory() as tmp, ZipFile(REPORT / "o3-products.zip") as bundle:
        work = Path(tmp)
        published = work / "candidate/q1/program"
        published.parent.mkdir(parents=True)
        published.write_bytes(bundle.read("candidate/q1/program"))
        assert sha(published) == load(REPORT/"o3-build-manifest.json")["products"]["candidate/q1"]["elf"]
        with patch.object(o3_compatibility, "OUT", work):
            result = o3_compatibility.patch()
    reference = load(REPORT/"o3-compatibility.json")["patch"]
    for k in ("baseELF", "baseIO", "editedIO", "initialProof", "editedProof"):
        assert result[k] == reference[k], k
    assert result["edited"]["artifactHash"] == reference["edited"]["artifactHash"]
    # Do not publish ephemeral workspace paths.
    return {"requests":result["requests"], "base":result["base"], "baseELF":result["baseELF"],
            "editedELF":result["edited"]["artifactHash"], "editedBuildID":result["edited"]["buildID"],
            "verify":result["edited"]["status"], "cleanMatch":result["incremental"]["reference"]["identical"],
            "initialProof":result["initialProof"], "editedProof":result["editedProof"],
            "baseIO":result["baseIO"], "editedIO":result["editedIO"]}


CONTROLS = {"machine":machine, "indexes":indexes, "direct":direct, "patch":direct_patch}


def collect():
    pins = {}
    for name in ("o2-machine","o2-backend-before","o2-backend-after","o3-clients","o3-proofs","o3-compatibility"):
        filename = name+".json"
        manifest = load(REPORT / (name[:2]+"-build-manifest.json"))
        ref = manifest["controls"][filename]
        pins[filename] = sha(REPORT/filename)
        assert pins[filename] == (ref if isinstance(ref,str) else ref["sha256"])
    report = {"format":"AURA.O8.Compiler/1", "finalRevision":FINAL, "primaryEvidence":pins,
              "controls":{case:load(OUT/(case+".json")) for case in (*NUMERIC,*CONTROLS)}}
    target = REPORT / "o8-compiler.json"
    target.write_bytes(canonical(report)+b"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=(*NUMERIC,*CONTROLS,"collect","all"), default="all", nargs="?")
    case = parser.parse_args().case
    subprocess.run(["git","diff","--quiet",FINAL,"--","native","runtime","catalog","schemas",
                    "aura","aura-ai","examples/flow"], cwd=ROOT, check=True)
    for part in ((*NUMERIC,*CONTROLS,"collect") if case == "all" else (case,)):
        if part == "collect":
            collect()
        else:
            save(part, numeric(part) if part in NUMERIC else CONTROLS[part]())
        print("Verified", part, flush=True)
