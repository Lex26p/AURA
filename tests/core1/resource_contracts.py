"""Run one Core1 ownership client and re-link its verified objects to a controlled provider."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT,load,sha
from allocation_package import verify_sources
from system_contract_tests import build

CODE=ROOT/"native/core1-compiler"
sys.path.insert(0,str(CODE))
import cli  # sets up the archived W5 tool imports
from allocation_link import inspect_image
from w5 import elf

OUT=ROOT/"build/core1/r10/ownership"
SOURCE=ROOT/"examples/hardening/ownership.cj1"
PROVIDER=ROOT/"tests/core1/resource_provider.c"
PROBE=ROOT/"tests/core1/resource_registry.c"
REPORT=ROOT/"evidence/core1/r10-ownership.json"


def run(args,**kwargs):
    return subprocess.run([str(x) for x in args],capture_output=True,check=True,timeout=600,**kwargs)


def execute(image,mode,limit=None):
    def constrain():
        resource.setrlimit(resource.RLIMIT_AS,(limit,limit))
    p=subprocess.run([image],input=struct.pack("<3I",mode,0,0),capture_output=True,timeout=90,
                     preexec_fn=constrain if limit else None)
    words=[v for v, in struct.iter_unpack("<I",p.stdout)]
    events=[{"action":action,"identity":lo+(hi<<32),"provider":provider,"value":value,"status":status}
            for action,lo,hi,provider,value,status in struct.iter_unpack("<6I",p.stderr)]
    assert p.returncode==0,(mode,p.returncode,words,events)
    return {"mode":mode,"exit":p.returncode,"addressSpaceLimit":limit,"words":words,"events":events}


def observe(result,injected):
    live={}
    retired=[]
    failed=[]
    for event in result["events"]:
        kind,ident,value=event["action"],event["identity"],event["value"]
        assert event["provider"]==77 and ident and (kind in (1,2,3))
        if kind==1:
            assert ident not in live
            live[ident]=value
        elif kind==2:
            assert live.pop(ident)==value and event["status"]==0
            retired.append(value)
        else:
            assert live[ident]==value and event["status"]==8
            failed.append((ident,value))
    assert not live and retired==[44,33,22,11],(live,retired)
    assert len(failed)==int(injected)
    if injected:
        assert failed[0][1]==22 and [(r["action"],r["value"]) for r in result["events"]][-4:]==[(2,33),(3,22),(2,22),(2,11)]
    assert result["words"]==([6,8] if injected else [6]),result


def controlled(image,manifest):
    # The fixture changes only the provider. Validate actual application code,
    # relocations and runtime objects against the ordinary published build.
    ir=Path(str(image)+".build")
    w5=load(ir/"backend.manifest.json")
    link=load(ir/"runtime-link.json")
    names=link["applicationObjects"]
    aliases=link["validation"]["runtimeBindings"]
    obj=image.parent/"refusing-provider.o"
    cc=Path(shutil.which("cc")).resolve()
    ld=Path(shutil.which("ld")).resolve()
    nm=Path(shutil.which("nm")).resolve()
    assert all(sha(p)==link["tools"][key]["hash"]
               for p,key in [(cc,"cc"),(ld,"ld"),(nm,"nm")])
    run([cc,*link["ccFlags"],PROVIDER,"-o",obj])
    rt=[ir/"flow-runtime.o",ir/"owned_storage-runtime.o"]
    assert [sha(p) for p in rt]==[link["runtimeObject"],link["ownedRuntimeObject"]]
    for name in names:
        assert sha(ir/name)==w5["objects"][name]==manifest["intermediates"][name]
    assert sha(CODE/"allocation.ld")==link["sources"]["allocation.ld"]
    fixture=image.parent/"controlled"
    run([ld,*link["ldFlags"],"-T",CODE/"allocation.ld",*["--defsym="+a+"="+v for a,v in aliases.items()],
         *[ir/n for n in names],*rt,obj,"-o",fixture])
    units={n:elf.File((ir/n).read_bytes(),1) for n in names}
    verified=inspect_image(fixture,nm,units,aliases,w5["entrySymbol"])
    assert verified["applicationBytes"]==link["validation"]["applicationBytes"] and not verified["undefinedSymbols"]
    return fixture,{"fixtureSource":sha(PROVIDER),"fixtureObject":sha(obj),"elf":sha(fixture),
                    "ordinaryBuildID":manifest["buildID"],"applicationObjects":{n:sha(ir/n) for n in names},
                    "runtimeObjects":[sha(p) for p in rt],"relocations":verified["relocations"],
                    "applicationBytes":verified["applicationBytes"]}


def prohibited(compiler,image):
    codes={"lose-recovery-ticket":"UntransferredOwner","ticket-used-as-live-lease":"InvalidOwnershipType",
           "unchecked-creation":"FallibleResourceOperation","release-while-borrowed":"BorrowConflict"}
    original=sha(image),sha(Path(str(image)+".manifest.json"))
    reports={}
    with TemporaryDirectory() as tmp:
        for case,expected in codes.items():
            src=deepcopy(load(SOURCE))
            functions={f["id"]:f for f in src["modules"][0]["functions"]}
            cleanup=functions["closeWords"]["blocks"]
            if case=="lose-recovery-ticket":
                cleanup[0]["term"]["error"]["args"].remove("$pending")
            elif case=="ticket-used-as-live-lease":
                cleanup[1]["ops"].insert(0,{"id":"again","op":"lease.value","source":"ticket"})
            elif case=="unchecked-creation":
                cleanup[0]["ops"]=[{"op":"const","id":"p","type":"U32","value":33},
                                    {"op":"lease.new","id":"owner2","provider":"p","value":"p"}]
            else:
                cleanup[0]["ops"]=[{"op":"vec.borrow","id":"loan","source":"owner"}]
            path=Path(tmp)/(case+".cj1")
            path.write_text(json.dumps(src))
            verdict=build(compiler,path,image)
            assert not verdict["published"] and verdict["status"]=="Rejected",verdict
            actual=verdict["diagnostics"][0]["code"]
            assert actual==expected and original==(sha(image),sha(Path(str(image)+".manifest.json"))),(case,verdict)
            reports[case]={"code":actual,"published":False,"previousPreserved":True}
    return reports


def removal(compiler,reuse):
    source=ROOT/"examples/hardening/removal.cj1"
    image=OUT/"removal/client"
    if not reuse:
        verdict=build(compiler,source,image)
        assert verdict["published"] and verdict["status"]=="Accepted",verdict
    ir=Path(str(image)+".build")
    manifest=load(Path(str(image)+".manifest.json"))
    assert load(ir/"resolved.cj1")==load(source) and sha(image)==manifest["artifactHash"]
    verify_sources([CODE,ROOT/"tools",ROOT/"manifests"],manifest["hostSources"])
    verify_sources([CODE,ROOT/"runtime"],load(ir/"runtime-link.json")["sources"])
    verify_sources([ROOT/"catalog"],{name+".json":pin for name,pin in manifest["catalogHashes"].items()})
    fixture,link=controlled(image,manifest)
    test={}
    for key,exe,words,actions in (("normal",image,[1,2],[1,2]),("refusal",fixture,[1,8,2],[1,3,2])):
        observed=execute(exe,0)
        events=observed["events"]
        assert observed["words"]==words and [e["action"] for e in events]==actions,observed
        assert len({e["identity"] for e in events})==1 and all(e["value"]==22 for e in events)
        test[key]=observed
    document={"status":"Accepted","source":sha(source),"compiler":sha(compiler),"buildID":manifest["buildID"],
              "elf":sha(image),"controlledLink":link,"runs":test}
    (REPORT.parent/"r10-removal.json").write_text(json.dumps(document,indent=2,sort_keys=True)+"\n")
    print("Accepted: empty, successful removal, interrupted removal and retry",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r9/compiler/core1c")
    parser.add_argument("--reuse",action="store_true",help="verify the already published client against its source and manifest")
    parser.add_argument("--removal-only",action="store_true",help="run only the checked removal experiment")
    args=parser.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    compiler=args.compiler.absolute()
    if args.removal_only:
        removal(compiler,args.reuse)
        return
    image=OUT/"client"
    if not args.reuse:
        verdict=build(compiler,SOURCE,image)
        assert verdict["status"]=="Accepted" and verdict["published"],verdict
    manifest=load(Path(str(image)+".manifest.json"))
    assert sha(image)==manifest["artifactHash"] and sha(compiler)==manifest["compiler"]["artifactHash"]
    ir=Path(str(image)+".build")
    assert load(ir/"resolved.cj1")==load(SOURCE)
    verify_sources([CODE,ROOT/"tools",ROOT/"manifests"],manifest["hostSources"])
    verify_sources([ROOT/"catalog"],{name+".json":pin for name,pin in manifest["catalogHashes"].items()})
    verify_sources([CODE,ROOT/"runtime"],load(ir/"runtime-link.json")["sources"])
    ordinary=execute(image,0)
    observe(ordinary,False)
    initial=execute(image,1,48*1024*1024)
    assert initial["words"]==[1,111] and not initial["events"],initial
    large=execute(image,3)
    assert large["words"]==[1048577,524288,0] and not large["events"],large
    test_image,provenance=controlled(image,manifest)
    interrupted=execute(test_image,0)
    observe(interrupted,True)
    negative=prohibited(compiler,image)
    harness=OUT/"runtime-contracts"
    run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pthread",PROBE,PROVIDER,"-o",harness])
    native=run([harness])
    assert not native.stderr,native.stderr
    report={"format":"AURA.Core1.ResourceAcceptance/1","status":"Accepted","source":sha(SOURCE),
            "compiler":sha(compiler),"buildID":manifest["buildID"],"elf":sha(image),
            "ordinaryPartial":ordinary,"linuxOOM":initial,"largeVector":large,"interruptedPartial":interrupted,
            "controlledLink":provenance,"refusals":negative,
            "native":{"probe":sha(PROBE),"elf":sha(harness),"runtime":sha(ROOT/"runtime/owned_storage.c"),
                      "observations":native.stdout.decode().splitlines()}}
    REPORT.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("Accepted: true Linux ENOMEM and retry, 1048578 elements, interruptible nested Vec cleanup, 1200 regions",flush=True)
    removal(compiler,args.reuse)


if __name__=="__main__":
    main()
