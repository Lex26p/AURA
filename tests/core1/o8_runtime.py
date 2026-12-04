"""Qualify O4/O5 on the O7 runtime; timings come from the original paired series."""
import argparse
import json
import os
from pathlib import Path
from statistics import median
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from allocation_package import canonical, check_build_id, digest
from r16_suite import ROOT, EVIDENCE, cli, load, sha
from r19_delivery import checksums
from r19_linux_io import pool_case
from r19_workers import qualify
from r15_scheduler import fixture, run_case
from o4_clients import observe
import o4_contracts
from o5_q4_cost import COUNTS, EXPECTED, VALUES

DEST = ROOT / "evidence/optimization"
O8 = ROOT / "build/core1/o8/runtime"
R19 = "e6276281428144145a23aea98d37b99aa4fdf428"
O7 = "d82b75bd0c8c652c6b29f5a72e852c2458c00f82"
sys.path[:0] = [str(ROOT/"research/optimization"/stage) for stage in ("o4", "o5")]
import bench
import q4_trace
import r6


def original_series(o4, o5):
    counts = load(DEST/"o4-measurements.json")
    assert sha(DEST/"o4-measurements.json") == o4["controls"]["o4-measurements.json"]
    assert sha(Path(bench.__file__)) == counts["observer"]
    pairs = {}
    for workers in (1, 2, 4):
        key = f"n576/last/w{workers}"
        rows = counts["pairs"][key]
        assert [row["order"] for row in rows] == ["AB","BA","AB","BA"]
        ops = counts["plainOperations"]
        for row in rows:
            assert all(s["completed"] == ops and s["errors"] == 0 and
                       s["checksum"] == ops*81723541 for s in row["samples"].values())
        time = bench.paired_result(rows, "wallNs", counts["AA"][key])
        throughput = {v:median(ops*1e9/row["samples"][v]["wallNs"] for row in rows)
                      for v in ("base","candidate")}
        assert time == counts["comparison"][key]["wall"]
        assert throughput == counts["comparison"][key]["medianThroughputReadsPerSecond"]
        assert time["consistentlyLower"] == (workers in (1, 4))
        pairs[workers] = {"wall":time, "readsPerSecond":throughput}
    cost = load(DEST/"o5-q4-cost.json")
    assert sha(DEST/"o5-q4-cost.json") == o5["receipts"]["o5-q4-cost.json"]
    assert sha(ROOT/"tests/core1/o5_q4_cost.py") == o5["observers"]["tests/core1/o5_q4_cost.py"]
    assert cost["products"]["base"]["elf"] == o5["products"]["q4"]["elf"]
    assert cost["inputs"] == list(VALUES) and cost["expectedWords"] == EXPECTED
    q4 = {}
    for workers in COUNTS:
        rows = cost["runs"][str(workers)]
        assert len(rows) == 4 and all(r["order"] == ["base","base"] and len(r["samples"]) == 2 for r in rows)
        wall = [s["wallNs"] for r in rows for s in r["samples"]]
        delta = [wall[i+1]-wall[i] for i in range(0,8,2)]
        summary = cost["summary"][str(workers)]
        assert median(wall) == summary["base"]["wallNs"]["p50"] and delta == summary["pairedAAWallDeltaNs"]
        q4[workers] = {"runs":len(wall), "medianWallNs":median(wall), "pairedAAWallDeltaNs":delta}
    return {"O4":pairs, "O5":q4,
            "sources":{name:sha(DEST/name) for name in ("o4-measurements.json","o5-q4-cost.json")}}


def extracted(bundle, prefix, work):
    manifest = json.loads(bundle.read(prefix+"/program.manifest.json"))
    check_build_id(manifest, b"aura:core1-program:build:1\0")
    folder = work/prefix
    (folder/"program.build").mkdir(parents=True)
    image = folder/"program"
    image.write_bytes(bundle.read(prefix+"/program"))
    assert sha(image) == manifest["artifactHash"]
    image.chmod(0o700)
    for part,pin in manifest["intermediates"].items():
        target = folder/"program.build"/part
        assert target.resolve().is_relative_to((folder/"program.build").resolve())
        target.write_bytes(bundle.read(prefix+"/program.build/"+part))
        assert sha(target) == pin
    return image, manifest


def guarded_read(work, o4):
    controls = load(DEST/"o4-contracts.json")
    assert sha(DEST/"o4-contracts.json") == o4["controls"]["o4-contracts.json"]
    with patch.object(o4_contracts,"OUT",work/"contracts"):
        live = o4_contracts.collect("candidate")
    assert live["runtime"] == controls["candidate"]["runtime"]
    for name,suite in live["suites"].items():
        assert suite == controls["candidate"]["suites"][name], name
        assert suite["observations"] == controls["base"]["suites"][name]["observations"]
    archive = DEST/"o4-products.zip"
    assert sha(archive) == o4["archive"]["hash"]
    with ZipFile(archive) as bundle:
        checksums(bundle)
        debuggers = {}
        for version in ("base","candidate"):
            elf, manifest = extracted(bundle,version,work)
            product = o4["products"][version]
            assert manifest["artifactHash"] == product["elf"] and manifest["buildID"] == product["buildID"]
            debuggers[version] = observe(version,elf)
    with patch.object(bench, "OUT",work/"probes"):
        bench.build("candidate", None)
        ref = load(DEST/"o4-measurements.json")
        assert load(bench.OUT/"candidate/build.json") == ref["builds"]["candidate"]
        stale = bench.measure("candidate","observed",(576,575,1,True))
        current = bench.measure("candidate","observed",(576,575,1,False))
    observed = {name:{k:row[k] for k in ("completed","searches","found","visited","errors","wrongSearchID")}
                for name,row in (("stale",stale),("live",current))}
    return {"searches":debuggers, "controlledReads":observed, "runtime":live["runtime"],
            "suites":{name:{k:s[k] for k in ("elf","stdoutHash","observations")} for name,s in live["suites"].items()}}


def q2_cases(work, existing):
    receipt = load(EVIDENCE/"r19-q2.json")
    source = ROOT/receipt["source"]
    elf = O8/"q2/program" if existing is None else existing.absolute()
    if existing is None:
        cli("build",source,"--output",elf)
    manifest = load(Path(str(elf)+".manifest.json"))
    verified = cli("verify",elf,"--source",source,"--build-id",manifest["buildID"])
    assert sha(elf) == verified["artifactHash"] == receipt["elf"]
    original = load(EVIDENCE/"r19-build-manifest.json")["products"]["Q2"]
    bundle = EVIDENCE/original["archive"]
    assert sha(bundle) == receipt["archive"]
    with ZipFile(bundle) as historical:
        checksums(historical)
        assert digest(historical.read(original["elfPath"])) == receipt["elf"]
    cases = {name:pool_case(elf,work,policy) for name,policy in (("normal",0),("release-refused",4))}
    assert cases == receipt["cases"]
    return {"elf":sha(elf), "buildID":verified["buildID"], "R16":verified["status"],
            "historicalBuildID":original["buildID"], "archive":sha(bundle), "cases":cases}


def r6_controls(work):
    original = load(DEST/"o5-r6.json")
    with patch.object(r6, "BUILD",work/"r6"):
        build = r6.build("candidate")
        assert build["runtime"] == original["build"]["runtime"]
        assert build["runtimeObjects"] == original["build"]["runtimeObjects"]
        result = r6.run(r6.BUILD/"candidate/observed","threeGroups",r6.physical_cores()[:2])
    historical = original["samples"]["threeGroups/w2"]["observed"]
    assert result["orderedOutput"] == historical["orderedOutput"]
    counters = {k:result["counters"][k] for k in ("creates","joins","enqueues","dequeues","finishes")}
    assert counters == {k:historical["counters"][k] for k in counters}
    sample = load(DEST/"o5-r6-controls.json")
    rt = ROOT/"runtime"
    unit, exe = work/"r6.o",work/"queue"
    subprocess.run(["cc",*r6.CC_FLAGS,"-I",rt,"-c",rt/"concurrency.c","-o",unit],check=True)
    assert sha(unit) == sample["runtimeObject"]
    subprocess.run(["cc",*r6.CC_FLAGS,"-I",rt,r6.HERE/"r6_queue_contract.c",unit,*r6.LINK_FLAGS,"-o",exe],check=True)
    assert sha(exe) == sample["elf"]
    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    run = subprocess.run([exe],env=env|{"AURA_TASKS":"4","AURA_WORKERS":"1"},capture_output=True,
                         text=True,timeout=30,check=True)
    assert run.stdout.splitlines() == [sample["output"]] and not run.stderr
    return {"threeGroups":counters,"orderedOutput":result["orderedOutput"],
            "queueControl":sample["output"],"runtimeObject":sha(unit)}


def workers(work, o5):
    archive = DEST/"o5-products.zip"
    assert sha(archive) == o5["archive"]
    programs = {}
    with ZipFile(archive) as bundle:
        checksums(bundle)
        for name,item in o5["products"].items():
            image, manifest = extracted(bundle,name,work)
            assert sha(image) == item["elf"] and manifest["buildID"] == item["buildID"]
            programs[name] = image
    traces = [qualify(programs["q4"],n,list(VALUES),work) for n in COUNTS]
    scheduler = run_case(programs["r15"],work,31,1,0)
    # One instrumented execution suffices here. Use the O5 FIFO oracle; skip its timing series.
    probe = work/"fifo"
    probe.mkdir()
    linked = q4_trace.build(probe,work,"r15")
    obj = fixture(work)
    pages = [(i*11371)^(i//3) for i in range(31*3+17)]
    words = [31,2,len(pages),len(obj),100000,*pages,*obj]
    trace = probe/"events"
    run = subprocess.run([probe/"diagnostic"],input=struct.pack(f"<{len(words)}Q",*words),
                         env=os.environ|{"AURA_O5_EVENTS":str(trace)},check=True,capture_output=True,timeout=60)
    assert not run.stderr
    q4_trace.verify("r15",run.stdout,2,pages,obj)
    events = [q4_trace.E(int(lane),tag,*map(int,numbers)) for lane,tag,*numbers in
              (line.split() for line in trace.read_text().splitlines())]
    fifo = q4_trace.registry(sorted(events,key=lambda event:event.wall),31)
    return {"R6":r6_controls(work), "R15":{k:scheduler[k] for k in ("tasks","published","negativeResults",
            "resourceHandlesClosed","cancelWithActiveParcel","earlySignalsCoalesced")},
            "R15FIFO":{k:fifo[k] for k in ("fifoVerified","fifoOrdinalsSha256","enqueues","dispatches",
                         "completed","terminalStates","verifiedResourceOwnersReleased")},
            "R15Replay":linked,"R15ELF":sha(programs["r15"]),"Q4ELF":sha(programs["q4"]),"Q4":traces}


def qualify_runtime(existing):
    o4 = load(DEST/"o4-build-manifest.json")
    o5 = load(DEST/"o5-build-manifest.json")
    # The only R19-to-final runtime edits are RT-01. Core R6/R15 and the clients are unchanged thereafter.
    source_scope = ["runtime","examples/process-scheduler","examples/memory-regions","examples/concurrency"]
    subprocess.run(["git","diff","--quiet",o5["baseline"],O7,"--",*source_scope],cwd=ROOT,check=True)
    subprocess.run(["git","diff","--quiet",o4["release"],o5["baseline"],"--","runtime"],cwd=ROOT,check=True)
    subprocess.run(["git","diff","--quiet",R19,o4["baseline"],"--","runtime"],cwd=ROOT,check=True)
    changed = subprocess.check_output(["git","diff","--name-only",R19,O7,"--","runtime"],cwd=ROOT,text=True).splitlines()
    assert changed == ["runtime/allocation.c","runtime/concurrency.c"]
    with TemporaryDirectory(prefix="aura-o8-runtime-") as tmp:
        work = Path(tmp)
        q2 = q2_cases(work,existing)
        result = {"format":"AURA.O8.Runtime/1","final":O7,"baseline":R19,"runtimeEdits":changed,
                  "historical":original_series(o4,o5),"guardedRead":guarded_read(work,o4),
                  "scheduler":workers(work,o5),"Q2":q2}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--built-q2",type=Path,help="independently verify this already-built current Q2")
    parser.add_argument("--output",type=Path,default=O8/"qualification.json")
    args = parser.parse_args()
    receipt = qualify_runtime(args.built_q2)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_bytes(canonical(receipt)+b"\n")
    print("Accepted Q2, Q4, O4 read contracts and counts, R6 reuse and R15 FIFO/cancellation/Join.")
