"""Qualify the published Q8 change on the final compiler through the R17 wire."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch
import json
import shutil
import subprocess
import sys

from allocation_package import canonical, digest
from o6_controls import file_change
from o6_delivery import git_sources
from o6_views import profile_reads
from r17_suite import Session
from r19_numeric import EXAMPLES, ROOT, load, observe, sha


PIN = "d82b75bd0c8c652c6b29f5a72e852c2458c00f82"
EVIDENCE = ROOT / "evidence/optimization"
NATIVE = ROOT / "native/core1-compiler"
sys.path.insert(0, str(NATIVE))
sys.path.insert(0, str(ROOT / "research/optimization/o6"))
import ai_cli  # Establish the production compiler's import paths.
from ai_query import diff
from index_control import BASE, diff_edges, module


def historical():
    manifest = load(EVIDENCE / "o6-build-manifest.json")
    source_names = ["index", "controls"]
    quantities = {}
    index = load(EVIDENCE / "o6-index.json")
    for variant in ("base", "candidate"):
        source_names.extend(f"{variant}-{stage}" for stage in ("diagnostic", "ordinary"))
        source_names.append("get-" + variant)
        diagnostic = load(EVIDENCE / f"o6-{variant}-diagnostic.json")
        row, = [r for r in diagnostic["runs"][0]["rows"] if r["operation"] == "Patch"]
        counts = row["diagnostic"]["q8"]["counts"]
        visits = sum(v["visits"] for v in index["comparison"]["edgeScansPerDiff"].values())
        route, = [r for r in load(EVIDENCE / f"o6-{variant}-ordinary.json")["runs"] if r["mode"] == "B"]
        get = load(EVIDENCE / f"o6-get-{variant}.json")["probes"]["indexPart"]
        quantities[variant] = {"nodesBuilt": counts["builtIndexNodes"], "edgesBuilt": counts["builtGraphEdges"],
            "diffEdgeVisits": counts["calls.diff"] * visits, "cj1BytesRead": sum(get["cj1Bytes"].values()),
            "getWireBytes": get["stdoutBytes"], "q8AddressedWallNs": route["elapsedNs"]}
    assert [list(v.values())[:5] for v in quantities.values()] == [
        [372, 390, 754, 6729, 394], [186, 195, 377, 0, 394]]
    assert [round(v["q8AddressedWallNs"]/1e9, 2) for v in quantities.values()] == [203.71, 203.82]
    pins = {f"o6-{name}.json": sha(EVIDENCE / f"o6-{name}.json") for name in source_names}
    assert all(manifest["observations"][name] == value for name, value in pins.items())
    compiler = {f"native/core1-compiler/{p.name}": sha(p) for p in sorted(NATIVE.glob("ai_*.py"))}
    assert compiler == git_sources(PIN, compiler) == git_sources(manifest["release"], compiler)
    return manifest["products"]["candidate"], {"qualifiedCompiler": PIN, "o6Compiler": manifest["release"],
        "historicalO6": quantities, "receipts": pins, "r17Producer": compiler}


def competing_patch(client, changes):
    barrier = Barrier(2)
    request = {"action": "Patch", "baseRevision": client.rev, "changes": changes, "compareFull": True}
    def submit(label):
        barrier.wait(timeout=30)
        result = subprocess.run(["sh", ROOT / "aura-ai", "--workspace", client.store],
                                input=canonical({**request, "reason": label}), capture_output=True, timeout=900)
        assert not result.stderr
        return result.returncode, json.loads(result.stdout)
    with ThreadPoolExecutor(max_workers=2) as pool:
        (a, winner), (b, loser) = sorted(pool.map(submit, ("Q8 writer one", "Q8 writer two")), key=lambda r: r[0])
    assert (a, b) == (0, 1) and winner["status"] == "Accepted" and winner["result"]["published"]
    assert loser["status"] == "Rejected" and not loser["published"]
    conflict, = loser["diagnostics"]
    assert conflict["code"] == "RevisionConflict"
    client.rev = winner["revision"]
    assert client.directory.name == client.rev[7:] and len(list((client.store / "revisions").iterdir())) == 2
    return winner["result"], conflict["code"]


def verify_indices(old_dir, new_dir, work):
    # Use the pre-O6 one-pass reference indexer as an oracle on the *same*
    # workspace IDs. Each Init deliberately mints a new project namespace.
    legacy_file = work / "reference_index.py"
    source = subprocess.check_output(["git", "show", BASE+":native/core1-compiler/ai_index.py"], cwd=ROOT)
    assert digest(source) == load(EVIDENCE/"o6-index.json")["oldIndexer"]
    legacy_file.write_bytes(source)
    legacy = module("o8_reference_index", legacy_file)
    indices = []
    details = []
    for folder in (old_dir, new_dir):
        index = load(folder / "index.json")
        ir = folder / "program.build"
        context = {"namespace": index["project"], "anchors": {tuple(r["path"]): uid for uid, r in
                   index["nodes"].items() if r["path"] is not None}, "visibility": load(folder / "visibility.json")}
        reference = legacy.build(load(ir / "resolved.cj1"), load(ir / "semantic-plan.json"),
                                 lowering=load(ir / "lowering-map.json"), **context)
        assert reference == index and sha(folder/"index.json") == load(folder/"revision.json")["files"]["index"]
        bindings = [b for r in index["nodes"].values() for b in r.get("origin", [])]
        details.append({"index": sha(folder/"index.json"), "nodes": len(index["nodes"]), "edges": len(index["edges"]),
                        "machineBindingsWithRanges": sum(bool(b.get("assemblyLines")) for b in bindings)})
        indices.append(reference)
    expected = diff(*indices)
    assert expected == load(new_dir/"diff.json")
    scans = diff_edges(*indices, expected)
    assert [v["visits"] for v in scans.values()] == [182,195]
    return {"referenceIndexer": digest(source), "revisions": details, "diff": sha(new_dir/"diff.json"),
            "edgeVisits": scans}


def run(work, products):
    src = work / "project.cj1"
    shutil.copyfile(EXAMPLES / "group-u64.cj1", src)
    for row in load(src)["modules"]:
        shutil.copyfile(EXAMPLES / row["source"], work / row["source"])
    client = Session(work, src)
    init = client.call("Init", source=str(src))
    first, before = client.rev, client.directory
    print("Q8 Init accepted", flush=True)
    view = client.call("Inspect", kind="function", fields=["id","name"])
    caller, = [r["id"] for r in view["items"] if r["name"] == "main"]
    target, = [r["id"] for r in view["items"] if r["name"] == "sumValues"]
    site, = client.call("Query", relation="calls", id=target, fields=["id","hash","definition"])["items"]
    plus, = client.call("Query", relation="operations", id=target, name="+", fields=["id"])["items"]
    assert site["definition"] == caller
    with patch("o6_views.save") as capture:
        profile_reads(client.store, "o8")
    reads = capture.call_args.args[1]["probes"]
    assert reads["indexPart"]["stdoutBytes"] == 394 and not reads["indexPart"]["cj1Bytes"]
    assert reads["indexPart"]["readSourcesCalls"] == 0 and reads["sourcePart"]["readSourcesCalls"] == 1
    assert sum(reads["sourcePart"]["cj1Bytes"].values()) == 6729
    hist = load(ROOT / "evidence/core1/r19-ai.json")
    changes = hist["changes"]
    changes[0]["target"] = init["project"]
    assert site["hash"] == changes[3]["expect"]["hash"]
    changes[3]["target"], changes[4]["target"] = site["id"], plus["id"]
    preview = client.call("Validate", changes=changes)
    assert not preview["published"] and first == client.rev
    # Each new request must authenticate the appropriate revision input.
    index_path = before / "index.json"
    with file_change(index_path, index_path.read_bytes()+b" "):
        bad_index = client.call("Get", expected="VerificationFailed", id=site["id"], part=["definition"])
    with file_change(src, src.read_bytes()+b" "):
        stale_source = client.call("Patch", expected="RevisionConflict", changes=changes)
    obj = before / "program.build/structured.o"
    with file_change(obj, obj.read_bytes()+b" "):
        bad_product = client.call("Verify", expected="VerificationFailed")
        assert bad_product["compilerDiagnostics"][0]["code"] == "ObjectIdentity"
    print("Q8 Validate and integrity controls accepted, two writers starting", flush=True)
    winner, conflict = competing_patch(client, changes)
    assert winner["analysis"] == preview["analysis"]
    assert winner["incremental"]["reference"]["identical"]
    edited = client.directory
    old_projection = client.call("Get", revision=first, id=site["id"], part=["source",1])["item"]["value"]
    new_projection = client.call("Get", id=site["id"], part=["source",1])["item"]["value"]
    assert (old_projection, new_projection) == ("sumValues","combine")
    assert client.find("sumValues","function")["id"] == target and client.find("main","function")["id"] == caller
    retired = client.call("Get", id=plus["id"], expected="StaleID")
    stale = client.call("Patch", baseRevision=first, changes=changes, expected="RevisionConflict")
    delta = client.call("Diff", fromRevision=first, toRevision=client.rev, limit=1000)
    assert delta["summary"] == hist["diff"] and delta["nextCursor"] is None
    assert [r["revision"] for r in client.call("History")["items"]] == [client.rev, first]
    indices = verify_indices(before, edited, work)
    print("Q8 Diff and lowering checked, running clean comparison and independent Verify", flush=True)
    built = client.call("Build", compareFull=True)
    verified = client.call("Verify")
    clean = built["incremental"]["reference"]
    assert clean["identical"] and clean["elf"] == built["artifactHash"] == verified["artifactHash"] == sha(edited/"program")
    assert winner["artifactHash"] == clean["elf"] == products["edited"]["elf"]
    assert init["artifactHash"] == sha(before/"program") == products["original"]["elf"]
    words = [3, (1<<64)-1, 2, 5, 1, 7, 2, 3]
    observations = [observe(folder/"program", words, products[k]["observed"]) for k, folder in
                    (("original",before),("edited",edited))]
    return {"status":"Accepted", "project":init["project"], "base":first, "current":client.rev, "writes":1,
            "race":conflict, "history":[client.rev,first], "acceptedPatch":winner["buildID"],
            "clean":clean, "r16ThroughR17":verified, "observed":observations, "oldELF":init["artifactHash"],
            "editedELF":winner["artifactHash"], "diffSummary":delta["summary"], "indexOracle":indices,
            "analysis":winner["analysis"], "stableIDs":{"site":site["id"],"caller":caller,"supplier":target},
            "sourceOperand":[old_projection,new_projection], "rejected":{"afterBaseAdvanced":stale["code"],
            "retiredOccurrence":retired["code"], "index":bad_index["code"], "changedOwnerSource":stale_source["code"],
            "object":bad_product["compilerDiagnostics"][0]["code"]}, "get":reads}


if __name__ == "__main__":
    products, result = historical()
    with TemporaryDirectory(prefix="aura-o8-q8-") as scratch:
        result["current"] = run(Path(scratch), products)
    result.update(format="AURA.O8.Q8/1", test=sha(Path(__file__)))
    (EVIDENCE/"o8-interface.json").write_bytes(canonical(result)+b"\n")
    print("Accepted current Q8, R16/R17, conflicting publications, independent index and two ELF observations.")
