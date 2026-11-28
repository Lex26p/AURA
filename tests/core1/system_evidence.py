"""Combine verified R7 products, native probes, previous release comparisons and independent schema tests."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from allocation_contracts import load, sha, ROOT
from allocation_package import canonical, check, check_build_id, digest, verify_sources
from system_contract_tests import CASES, EXAMPLES, FIXTURES, HISTORICAL, OUT
from system_edges import cases as edge_cases
from system_schema import schema_tests

CODE=ROOT/"native/core1-compiler"
sys.path.insert(0,str(CODE))
from system_wire import EFFECTS, SystemPolicy


def policy_tests(image):
    oracle=SystemPolicy(image)
    granted=0
    for irq in (False,True):
        for declared in (False,True):
            for effect in EFFECTS:
                allowed=declared and (not irq or effect in ("memory","mmio","interrupt"))
                check(oracle.allows(effect,declared=declared,interrupt=irq)==allowed,effect)
                granted+=int(allowed)
    malformed=subprocess.run([image,"--system"],input=b"invalid",capture_output=True,timeout=10)
    check((malformed.returncode,malformed.stdout,malformed.stderr)==(64,b"",b""),"malformed native policy frame")
    return {"decisions":len(EFFECTS)*4,"allowed":granted,"malformedExit":malformed.returncode}


def collect(work):
    compiler=work/"compiler/core1c"
    cm=load(Path(str(compiler)+".manifest.json"))
    check(sha(compiler)==cm["artifactHash"],"R7 compiler")
    check_build_id(cm,b"aura:core1-compiler:build:1\0")
    all_cases=load(work/"cases.json")
    cases={r["id"]:r for r in all_cases["cases"]}
    expected=set(EXAMPLES)|set(FIXTURES)|{r["id"] for r in load(CASES/"negative.json")}
    check(all_cases["pass"] is True and all_cases["compiler"]==sha(compiler) and len(all_cases["cases"])==len(expected)
          and set(cases)==expected and all(r["pass"] is True for r in cases.values()),"complete acceptance matrix")
    for name in set(EXAMPLES)|set(FIXTURES):
        image=work/"acceptance"/name
        row=cases[name]
        m=load(Path(str(image)+".manifest.json"))
        link=m["system"]["runtimeLink"]
        check(row["elf"]==sha(image)==m["artifactHash"] and row["buildID"]==m["buildID"] and
              m["compiler"]["buildID"]==cm["buildID"] and m["system"]["producer"]==cm["producer"],name)
        check(digest(canonical(load(ROOT/row["source"])))==m["sourceHash"],name+" source capture")
        verify_sources([CODE,ROOT/"tools",ROOT/"manifests"],m["hostSources"])
        verify_sources([ROOT/"catalog"],{k+".json":h for k,h in m["catalogHashes"].items()})
        verify_sources([ROOT/"runtime",CODE],link["sources"])
        check(m["system"]["backendImage"]==link["carrierELF"] and link["format"]=="AURA.Core1.SystemLink/1" and
              link["artifactHash"]==row["elf"] and link["validation"]["applicationBytes"]>0
              and not link["validation"]["undefinedSymbols"],name+" ELF validation")
    history=load(work/"historical.json")
    check(history["pass"] is True and history["compiler"]==sha(compiler)
          and {r["id"] for r in history["cases"]}==set(HISTORICAL) and all(r["pass"] for r in history["cases"]),
          "historical binaries")
    native=load(work/"system-native.json")
    check(native["pass"] is True and all(sha(ROOT/k)==h for k,h in native["sources"].items()),"system runtime sources")
    for run in (native["native"],native["sanitizers"]):
        check(run["exit"]==0 and run["directExit"]==43 and len(run["observations"])>=14,"system runtime")
        unmap=run["unmapFailure"]
        check(unmap["initialErrno"]==unmap["retryErrno"]==38 and unmap["revoked"]
              and unmap["unmapCalls"]==3 and unmap["kernelMappingReleased"],"mapping cleanup after errno")
    ffi=load(work/"ffi.json")
    check(ffi["status"]=="Accepted" and ffi["exit"]==3 and not ffi["stdoutHex"] and not ffi["stderrHex"]
          and ffi["foreignSpan"]["elf"]==cases["foreignSpan"]["elf"],"owner-provided C ABI")
    def denied(verdict,code):
        return (verdict["status"]=="Rejected" and verdict["published"] is False and
                [d["code"] for d in verdict["diagnostics"]]==[code])
    check(denied(ffi["negative"],"IncompatibleForeignABI") and
          denied(ffi["absoluteRelocation"],"IncompatibleRelocation") and
          all(denied(ffi["foreignSpan"]["failures"][code],code) for code in ("PointerPermission","StalePointer"))
          and all(denied(ffi["symbolConflicts"][key],"SystemSymbolConflict") for key in ("export","entry")),
          "independent ABI refusals")
    edges=load(work/"edges.json")
    expected_edges={name:code for name,_,code in edge_cases()}
    check(edges["pass"] is True and edges["compiler"]==sha(compiler) and
          {row["id"]:row["expected"] for row in edges["cases"]}==expected_edges and
          all(row["pass"] and denied(row,row["expected"]) for row in edges["cases"]),"callback and ownership cases")
    layout=load(work/"layout-tests.json")
    check(layout["pass"] is True and layout["bareMetalBoot"]=="Unknown" and len(layout["linuxELF"])==2
          and layout["linuxELF"][0]["elf"]==cases["sectionEntry"]["elf"]
          and layout["source"]==sha(ROOT/"examples/system/sectionEntry.cj1")
          and layout["baseScript"]==sha(CODE/"system_freestanding.ld")
          and all(r["exit"]==37 and not r["hostedInputs"] for r in layout["linuxELF"]),"freestanding Linux placement")
    return {"format":"AURA.Core1.SystemContracts/1","pass":True,"compiler":sha(compiler),"buildID":cm["buildID"],
            "baselineCommit":"f08c122013d101bda9a2e76877bb70ad1f087636","cases":all_cases["cases"],
            "historical":history["cases"],"native":native,"ffi":ffi,"layout":layout,"policy":policy_tests(compiler),
            "schema":schema_tests(),"edges":edges,"qualification":{"linuxUserSpace":"Accepted","physicalMMIO":"Unknown",
            "physicalDMA":"Unknown","hardwareIRQ":"Unknown","bareMetalBoot":"Unknown"}}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--products",type=Path,default=OUT)
    p.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r7-contracts.json")
    args=p.parse_args()
    result=collect(args.products)
    args.report.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(f"{len(result['cases'])} public CLI cases; {len(result['historical'])} historical binaries; "
          f"{len(result['schema'])} schema cases; {result['policy']['decisions']} native decisions: Accepted")
