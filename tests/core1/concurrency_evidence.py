"""Assemble R6 evidence from completed builds, native probes and independent profile checks."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from allocation_contracts import ROOT, load, sha, HISTORICAL, EXAMPLES as MEMORY_EXAMPLES
from allocation_package import check, check_build_id, verify_sources
from concurrency_contracts import CASES, DEFAULT, EXAMPLES, FIXTURES
from concurrency_schema import schema_tests

STATIC_CASES = {1:"nonSend",2:"nonSync",3:"captureConflict",4:"useAfterMove",5:"taskEscape",
                6:"unfinishedGroup",10:"borrowAcrossAwait",11:"sendSlice",14:"acceptedMessageReuse",
                15:"invalidMutex",16:"doubleReleaseAfterCancel",17:"unknownCapability"}
RUNTIME_CASES = {7:"RegistrationFailed",8:"R5.Ok",9:"Pending",12:"Full",13:"Closed",
                 16:"R5.StaleResource",18:"RuntimeViolation"}


def native_policy(image):
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    from task_wire import KINDS, MODES, TaskPolicy
    truth = {"value":{"U8","U32","sum"}, "move":{"heapBuf","poolBuf"},
             "share":{"U8","U32","sum","heapBuf","poolBuf"}, "mutex":{"mutex"}, "channel":{"channel"}}
    policy=TaskPolicy(image)
    for mode in MODES:
        for kind in KINDS:
            check(policy.capture(kind,mode)==(kind in truth[mode]),f"{kind}/{mode}")
    invalid=subprocess.run([image,"--tasks"],input=b"bad frame",capture_output=True,timeout=10)
    check((invalid.returncode,invalid.stdout,invalid.stderr)==(64,b"",b""),"malformed capture frame")
    return {"queries":len(MODES)*len(KINDS),"acceptedByMode":{k:sorted(v) for k,v in truth.items()},
            "malformedFrameExit":invalid.returncode}


def collect(directory):
    compiler=directory/"compiler/core1c"
    cid=load(Path(str(compiler)+".manifest.json"))
    check(sha(compiler)==cid["artifactHash"],"compiler")
    check_build_id(cid,b"aura:core1-compiler:build:1\0")
    runs=load(directory/"cases.json")
    by_id={r["id"]:r for r in runs["cases"]}
    static={r["id"]:r for r in load(CASES/"negative.json")}
    check(runs["compiler"]==sha(compiler) and runs["pass"] is True and len(by_id)==len(runs["cases"])
          and set(by_id)==set(EXAMPLES)|set(FIXTURES)|set(static) and all(r["pass"] for r in by_id.values()),
          "complete public CLI matrix")
    for name in {**EXAMPLES,**FIXTURES}:
        target=directory/"acceptance"/name
        manifest=load(Path(str(target)+".manifest.json"))
        link=manifest["allocation"]["runtimeLink"]
        verify_sources([ROOT/"native/core1-compiler",ROOT/"manifests",ROOT/"tools"],manifest["hostSources"])
        verify_sources([ROOT/"runtime"],link["sources"])
        check(sha(target)==by_id[name]["elf"]==link["artifactHash"] and
              manifest["compiler"]["buildID"]==cid["buildID"],name+" final ELF")
    historical=load(directory/"historical.json")
    baseline={r["id"]:r for r in load(ROOT/"evidence/core1/r5-contracts.json")["cases"]}
    check({r["id"] for r in historical}==set(HISTORICAL)|set(MEMORY_EXAMPLES)|{"provider-errors"} and
          all(r["pass"] and all(r[k]==baseline[r["id"]][k] for k in ("elf","exit","stderrHex","stdoutHex"))
              for r in historical),"historical binaries")
    native=load(directory/"native.json")
    for name,h in native["sourceSha256"].items():
        check(sha(ROOT/name)=="sha256:"+h,name)
    for run in (native["native"],native["sanitizers"]):
        check(native["status"]=="Accepted" and run["exitCode"]==0 and len(run["checks"])==6,
              "native runtime outcomes")
        for i,code in RUNTIME_CASES.items():
            check(run["negative"][str(i)]["code"]==code,"typed runtime case "+str(i))
    scenarios={}
    for i in range(1,19):
        row={}
        if i in STATIC_CASES:
            row["compilerCase"]=STATIC_CASES[i]
            check(by_id[STATIC_CASES[i]]["published"] is False,"failed candidate publication")
        if i in RUNTIME_CASES:
            row["nativeCase"]=str(i)
        check(row,"scenario "+str(i))
        scenarios[str(i)]=row
    return {"format":"AURA.Core1.ConcurrencyContracts/1","compiler":sha(compiler),"buildID":cid["buildID"],
            "pass":True,"cases":runs["cases"],"negativeScenarios":scenarios,"historical":historical,
            "native":native,"policy":native_policy(compiler),"schema":schema_tests()}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--products",type=Path,default=DEFAULT)
    parser.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r6-contracts.json")
    args=parser.parse_args()
    result=collect(args.products)
    args.report.write_text(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
    print(f"{len(result['cases'])} CLI cases, 18 negative scenarios, {len(result['historical'])} compatible binaries, "
          f"{len(result['schema'])} schema checks, {result['policy']['queries']} native witness decisions: Accepted")
