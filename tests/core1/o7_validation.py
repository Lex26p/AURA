"""Qualify stock R16/R17 and run link-only O7 images against the released client oracles."""
import argparse
import json
import os
from pathlib import Path
import shutil
from statistics import median
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns
from zipfile import ZipFile

from allocation_package import canonical, digest
from r16_suite import ROOT, inspect_image, load, sha
from r19_numeric import groups
from r19_workers import qualify as square_jobs


OUT=ROOT/"build/core1/o7/validation"
INPUT=ROOT/"build/core1/o7/inputs"
LINK=ROOT/"build/core1/o7/link"
DEST=ROOT/"evidence/optimization"
BASE="a43a61833c7acbc63077418c9afd54081ed27c85"
SOURCES={"q1":ROOT/"examples/flow/group-u64.cj1","q4":ROOT/"examples/process-scheduler/squares-project.cj1"}


def save(path,record):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(canonical(record)+b"\n")


def provider():
    source=OUT/"provider"
    source.mkdir(parents=True,exist_ok=True)
    receipt=load(ROOT/"evidence/core1/r19-abi.json")
    package=ROOT/"evidence/core1/r19-abi.zip"
    assert sha(package)==receipt["archive"]
    with ZipFile(package) as z:
        for name,key in (("source.cj1","sourceHash"),("provider.json","provider"),("provider.o","foreignObject")):
            raw=z.read("q5/"+name)
            assert digest(raw)==receipt["Q5"][key]
            (source/name).write_bytes(raw)
    return source


def invoke(args,input_bytes=None,expected=0,pass_fds=(),env=None):
    """RSS is GNU time/wait4's maximum for the command, not resident PT_LOAD bytes."""
    with TemporaryDirectory(prefix="aura-o7-time-") as scratch:
        timing=Path(scratch)/"time"
        argv=["/usr/bin/time","--quiet","-f","%M","-o",timing,*args]
        begin=monotonic_ns()
        p=subprocess.run(argv,input=input_bytes,capture_output=True,pass_fds=pass_fds,timeout=600,
                         env={**os.environ,"LC_ALL":"C","PYTHONHASHSEED":"11",**(env or {})})
        duration=monotonic_ns()-begin
        allowed=expected if isinstance(expected,tuple) else (expected,)
        assert p.returncode in allowed and not p.stderr,(args,p.returncode,p.stdout[:1000],p.stderr[:1000])
        return p.stdout,{"wallNs":duration,"maxRssKiB":int(timing.read_text())}


def source_args(case):
    if case=="q5":
        return OUT/"provider/source.cj1",["--ffi-provider",OUT/"provider/provider.json"]
    return SOURCES[case],[]


def verify(case,image,expected="Accepted"):
    source,extra=source_args(case)
    manifest=load(Path(str(image)+".manifest.json"))
    raw,usage=invoke(["sh",ROOT/"aura","verify",image,"--source",source,*extra,"--build-id",manifest["buildID"]],
                     expected=(0,1) if expected is None else int(expected!="Accepted"))
    report=json.loads(raw)
    assert expected is None or report["status"]==expected
    return {**usage,"status":report["status"],"code":report["diagnostics"][0]["code"] if report["diagnostics"] else None,
            "buildID":report.get("buildID"),"artifactHash":report.get("artifactHash"),"root":report.get("root")}


def structural(work,case="q1"):
    store=work/"workspace"
    records=[]
    def call(req):
        raw,usage=invoke(["sh",ROOT/"aura-ai","--workspace",store],canonical(req))
        report=json.loads(raw)
        assert report["status"]=="Accepted" and not report["diagnostics"],report
        result=report["result"]
        records.append({"action":req["action"],"revision":report["revision"],"buildID":result["buildID"],
                        "elf":result["artifactHash"],**usage})
        return report
    init=call({"action":"Init","source":str(SOURCES[case])})
    base=init["revision"]
    build=call({"action":"Build","revision":base,"compareFull":True})
    receipt=build["result"]["incremental"]["reference"]
    assert receipt["identical"] and receipt["elf"]==init["result"]["artifactHash"]
    checked=call({"action":"Verify","revision":base})
    assert checked["result"]["artifactHash"]==receipt["elf"]
    assert all(r["revision"]==base and r["elf"]==receipt["elf"] for r in records)
    return {"operations":records,"clean":receipt}


def q4_parent():
    reference=load(INPUT/"q4/program.manifest.json")
    with TemporaryDirectory(prefix="aura-o7-q4-parent-") as temp:
        result=structural(Path(temp),"q4")
    assert all(r["elf"]==reference["artifactHash"] for r in result["operations"])
    save(DEST/"o7-validation-q4-parent.json",{"format":"AURA.O7.Q4VerifiedParent/1","base":BASE,
         "archiveBuildID":reference["buildID"],"parentElf":reference["artifactHash"],"r17":result})
    print("Q4 parent Build and Verify both reproduced the delivered ELF",flush=True)


def current():
    provider()
    result={}
    for case in ("q1","q4","q5"):
        source,extra=source_args(case)
        folder=OUT/"current"/case
        folder.mkdir(parents=True,exist_ok=True)
        image=folder/"program"
        raw,build_usage=invoke(["sh",ROOT/"aura","build",source,"--output",image,*extra])
        built=json.loads(raw)
        assert built["status"]=="Accepted" and built["published"] and not built["diagnostics"],built
        accepted=verify(case,image)
        assert sha(image)==accepted["artifactHash"]==built["artifactHash"]
        result[case]={"build":build_usage,"verified":accepted,"layout":inspect_image(image)}
        print("R16",case,accepted["status"],accepted["artifactHash"],flush=True)
    with TemporaryDirectory(prefix="aura-o7-workspace-") as tmp:
        r17=structural(Path(tmp))
    assert r17["operations"][-1]["elf"]==result["q1"]["verified"]["artifactHash"]
    save(DEST/"o7-validation-stock.json",{"format":"AURA.O7.StockValidation/1","base":BASE,"R16":result,"R17":r17})
    print("R17 Q1 Init, clean Build and independent Verify accepted",flush=True)


def runtime(case,image,work):
    if case=="q1":
        oracle=groups(image,False)
        words,response=[3,(1<<64)-1,2,5,1,7,2,3],[0,2,1,7,2,8]
    elif case=="q4":
        oracle={}
        for workers in (1,4):
            observed=square_jobs(image,workers,list(range(1,9)),work)
            oracle[str(workers)]={"words":observed["output"],"distinctWorkerTIDs":len(observed["kernelTIDs"]),
                                  "validatedSlots":len(observed["slotTrace"])}
        words,response=[4,*range(1,9)],oracle["4"]["words"]
    else:
        oracle={}
        for n,expected in ((0,[10,47,1]),(1,[12,17179869219,1]),(2,[])):
            raw,usage=invoke([image],struct.pack("<Q",n),expected=70 if n==2 else 0)
            assert raw==struct.pack(f"<{len(expected)}Q",*expected),(case,n,raw)
            oracle[str(n)]={"output":expected,"exit":70 if n==2 else 0}
        words,response=[0],[10,47,1]
    before=struct.pack(f"<{len(words)}Q",*words)
    raw,usage=invoke([image],before)
    assert raw==struct.pack(f"<{len(response)}Q",*response)
    return {"cases":oracle,"rssInput":words,"rssOutput":response,"process":usage,"layout":inspect_image(image)}


def variants(strict=False):
    from o7_validation_bytes import compare
    closure=load(DEST/"o7-reachability.json")["products"]
    records={}
    clients=("q4","q5") if strict else ("q1","q4","q5")
    previous=load(DEST/"o7-validation-variants.json")["cases"] if strict else None
    for case in clients:
        records[case]={}
        original=INPUT/case
        with TemporaryDirectory(prefix="aura-o7-variants-") as tmp:
            work=Path(tmp)
            consumed=work/"program"
            shutil.copyfile(original/"program.manifest.json",work/"program.manifest.json")
            ir=work/"program.build"
            shutil.copytree(original/"program.build",ir)
            for mode in (("gc-retain-unknown",) if strict else ("base","sections","gc")):
                variant=LINK/case/mode
                comparison=compare(original/"program.build",variant,mode)
                missing={k for k,v in comparison["functions"].items() if "discardedSection" in v}
                assert missing<=set(closure[case]["missingClosedPaths"]),missing
                result=runtime(case,variant/"program",work)
                if mode!="base":
                    source=(previous if strict else records)[case]["base"]["runtime"]["cases"]
                    assert result["cases"]==source,(case,mode)
                if strict:
                    assert not missing
                shutil.copyfile(variant/"program",consumed)
                for name in ("structured.s","structured.o"):
                    shutil.copyfile(variant/name,ir/name)
                stock=verify(case,consumed,expected=None if mode=="base" else "Rejected")
                if mode=="base":
                    assert sha(consumed)==sha(original/"program")
                else:
                    assert stock["code"] in ("LoweringIdentity","ObjectIdentity"),(case,mode,stock)
                records[case][mode]={"comparison":comparison,"runtime":result,"verifyAgainstArchivedReceipt":stock}
                print("O7",case,mode,"missing",len(missing),"stock",stock["code"] or "Accepted",flush=True)
    name="o7-validation-retained.json" if strict else "o7-validation-variants.json"
    save(DEST/name,{"format":"AURA.O7.VariantValidation/1","base":BASE,
         "reachability":sha(DEST/"o7-reachability.json"),"cases":records})


def drop_root(case,mode,label,workdir):
    """Remove just the named input section or ABI symbol and run the real ld."""
    sys.path.insert(0,str(ROOT/"research/optimization/o7"))
    from link import arguments
    original=LINK/case/mode
    link=load(INPUT/case/"program.build/runtime-link.json")
    obs=load(LINK/"observations.json")["clients"][case][mode]
    with TemporaryDirectory(dir=workdir) as t:
        work=Path(t)
        for leaf in link["linkOrder"]:
            shutil.copyfile(original/leaf,work/leaf)
        obj="structured.o"
        if label=="export":
            obj="machine-abi.o"
            symbol="bridge_box"
            flags=["--redefine-sym",symbol+"=o7_absent_export"]
        else:
            if label=="start":
                symbol="_start"
                section=".text.start"
            else:
                row=obs["sections"][{"worker":"squareWorker","callback":"taggedStep"}[label]]
                symbol,section=row["symbol"],row["section"]
            flags=["--remove-section="+section,"--remove-section=.rela"+section]
        subprocess.run(["objcopy",*flags,original/obj,work/obj],check=True,capture_output=True)
        absent=subprocess.check_output(["nm","--defined-only",work/obj],text=True).splitlines()
        assert all(last.split()[-1]!=symbol for last in absent)
        args=arguments(link,case=="q4",obs["roots"],mapping=False)
        rejected=subprocess.run(args,cwd=work,capture_output=True,text=True,timeout=120,env={**os.environ,"LC_ALL":"C"})
        assert rejected.returncode!=0 and symbol in rejected.stderr and not (work/"program").exists(),rejected
        return {"symbol":symbol,"input":obj,"removed":flags,"mutatedObject":sha(work/obj),"linkExit":rejected.returncode,
                "diagnosticLines":[line for line in rejected.stderr.splitlines() if symbol in line]}


def negative():
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import cli
    import bootstrap  # initialize the same package roots as the public driver
    from consistency_native import verify as verify_machine
    from consistency_machine import read_machine
    from frontend import Diagnostic
    from w5.elf import ElfFault
    from o7_validation_bytes import Image,compare
    rows={}
    with TemporaryDirectory(prefix="aura-o7-integrity-") as scratch:
        work=Path(scratch)
        for case,label in (("q1","start"),("q4","worker"),("q5","callback"),("q5","export")):
            rows[label]=drop_root(case,"gc",label,work)
        original=OUT/"current/q1"
        wanted=load(original/"program.manifest.json")["artifactHash"]
        elf=work/"program"
        shutil.copy2(original/"program",elf)
        shutil.copyfile(original/"program.manifest.json",work/"program.manifest.json")
        ir=work/"program.build"
        shutil.copytree(original/"program.build",ir)
        plan,sir=(load(ir/name) for name in ("semantic-plan.json","sir.json"))
        for label,filename,expected in (("symbol","native-machine.json","StageSymbolMismatch"),
                  ("relocation","native-machine.json","StageRelocationMismatch"),
                  ("origin","lowering-map.json","StageControlMismatch")):
            path=ir/filename
            pristine=path.read_bytes()
            content=json.loads(pristine)
            if label=="symbol":
                content["functions"]["sumValues"]["symbol"]="o7_unknown_symbol"
            elif label=="relocation":
                function=next(row for row in content["functions"].values() if row["relocations"])
                function["relocations"][0][3]+=1
            else:
                del content["functions"]["sumValues"]
            path.write_bytes(canonical(content))
            try:
                verify_machine(ir,plan,sir,elf)
            except Diagnostic as exc:
                assert exc.code==expected,(exc.code,expected)
                rows[label]={"data":filename,"machineDiagnostic":exc.code,"detail":exc.detail,
                             "cli":verify("q1",elf,expected="Rejected")}
            else:
                raise AssertionError(label)
            path.write_bytes(pristine)
        # Flip a single file-backed instruction byte in a private image and verify it
        # without executing it. The original file and the revision receipt stay intact.
        image=Image(elf,2)
        va=image.symbol("aura_place_"+b"sumValues".hex())[0]
        at,=[ph[2]+va-ph[3] for ph in image.segments if ph[0]==1 and ph[3]<=va<ph[3]+ph[5]]
        changed=bytearray(elf.read_bytes())
        changed[at]^=1
        elf.write_bytes(changed)
        error=verify("q1",elf,expected="Rejected")
        assert error["code"]=="ELFIdentity"
        rows["damagedDistribution"]={"original":wanted,"changed":sha(elf),"offset":at,"cli":error}
        assert sha(original/"program")==wanted
        # Give a real ET_REL relocation a different undefined target, retaining
        # the original machine instruction and the original verified release.
        objwork=work/"wrong-relocation"
        objwork.mkdir()
        source=LINK/"q1/sections"
        for name in ("structured.s","program"):
            shutil.copyfile(source/name,objwork/name)
        changed_target="o7_absent_input_oracle"
        subprocess.run(["objcopy","--redefine-sym","aura_r11_read="+changed_target,
                        source/"structured.o",objwork/"structured.o"],check=True,capture_output=True)
        bad=Image(objwork/"structured.o",1)
        changed_sites=[site for section in bad.sites.values() for site in section if site[2]==changed_target]
        assert changed_sites
        try:
            compare(INPUT/"q1/program.build",objwork,"sections")
        except AssertionError as exc:
            fn,reason=exc.args[0]
            assert reason=="object function or relocations"
            rows["relocationTargetInObject"]={"from":"aura_r11_read","to":changed_target,
                "changedSites":len(changed_sites),"refusedFunction":fn,"reason":reason,"input":sha(objwork/"structured.o")}
        else:
            raise AssertionError("changed relocation destination was accepted")
        for case in ("q1","q4","q5"):
            try:
                read_machine(LINK/case/"sections")
            except (Diagnostic,ElfFault) as exc:
                rows["stockReader."+case]={"code":exc.code,"detail":exc.detail}
            else:
                raise AssertionError("unqualified split object passed the stock reader: "+case)
    save(DEST/"o7-validation-negative.json",{"format":"AURA.O7.NegativeValidation/1","base":BASE,"checks":rows})
    print("Confirmed required roots, actual R16 object reader, origin, relocation, symbol and ELF refusals")


def generics():
    from o7_validation_bytes import compare
    sys.path.insert(0,str(ROOT/"research/optimization/o7"))
    from sections import split_assembly
    owner=load(ROOT/"evidence/core1/r19-build-manifest.json")
    previous=owner["products"]["Q3"]
    archive=ROOT/"evidence/core1"/previous["archive"]
    assert sha(archive)==owner["archives"][archive.name]
    with TemporaryDirectory(prefix="aura-o7-q3-") as t, ZipFile(archive) as z:
        work=Path(t)
        baseline=work/"baseline"
        baseline.mkdir()
        product=json.loads(z.read("q3/program.manifest.json"))
        assert product["buildID"]==previous["buildID"] and product["artifactHash"]==previous["elf"]
        for name,expected in product["intermediates"].items():
            data=z.read("q3/program.build/"+name)
            assert digest(data)==expected,name
            (baseline/name).write_bytes(data)
        plan,machine,lower,link=(load(baseline/name) for name in
                 ("semantic-plan.json","native-machine.json","lowering-map.json","runtime-link.json"))
        asm=(baseline/"structured.s").read_bytes()
        split,sections=split_assembly(asm,plan,machine,lower)
        reordered={**plan,"functions":list(reversed(plan["functions"]))}
        assert split_assembly(asm,reordered,machine,lower)==(split,sections)
        (work/"structured.s").write_bytes(split)
        subprocess.run(["as","--64",work/"structured.s","-o",work/"structured.o"],check=True)
        objects=[work/name if name=="structured.o" else baseline/name for name in link["linkOrder"]]
        subprocess.run(["ld",*link["ldFlags"],"-T",ROOT/"native/core1-compiler/allocation.ld",*objects,
                        "-o",work/"program"],check=True,capture_output=True)
        report=compare(baseline,work,"sections")
        generic={name:row for name,row in report["functions"].items() if row["definition"]=="nodes.weight"}
        assert len(generic)==len({r["objectSection"] for r in generic.values()})==2
        for fn in plan["functions"]:
            if fn["id"] in generic:
                assert fn["operations"] and all("sourcePath" in r for r in fn["operations"])
                generic[fn["id"]]["sourceOperationsHash"]=digest(canonical(
                    [[r["id"],r["sourcePath"],r["opcode"]] for r in fn["operations"]]))
        save(DEST/"o7-validation-generics.json",{"format":"AURA.O7.GenericSections/1","archive":sha(archive),
             "baselineBuildID":product["buildID"],"sourceHash":product["sourceHash"],"plan":sha(baseline/"semantic-plan.json"),
             "stableAfterReordering":True,"checkedFunctions":len(report["functions"]),"sectionedElf":report["elf"],
             "sectionedObject":report["object"],"genericInstances":generic})
    print("Verified both nodes.weight instances, stable section names, operation ranges and final RX bytes")


def paired():
    from o7_validation_bytes import compare
    proofs=load(DEST/"o7-validation-variants.json")["cases"]
    results={}
    def stats(values):
        return {"min":min(values),"median":median(values),"max":max(values)}
    for case,records in proofs.items():
        def sample(mode):
            variant=LINK/case/mode
            begin=monotonic_ns()
            actual=compare(INPUT/case/"program.build",variant,mode)
            elapsed=monotonic_ns()-begin
            assert actual==records[mode]["comparison"]
            record=records[mode]["runtime"]
            words=record["rssInput"]
            raw,usage=invoke([variant/"program"],struct.pack(f"<{len(words)}Q",*words))
            expected=record["rssOutput"]
            assert raw==struct.pack(f"<{len(expected)}Q",*expected)
            return {"mode":mode,"oracleWallNs":elapsed,"programMaxRssKiB":usage["maxRssKiB"]}
        warmup=[sample(mode) for mode in ("base","sections","gc")]
        orders=[("base","base"),("base","base"),("base","sections"),("sections","base"),
                ("base","gc"),("gc","base")]
        pairs=[[sample(a),sample(b)] for a,b in orders]
        summary={}
        for label,group in (("AA",pairs[:2]),("sections",pairs[2:4]),("gc",pairs[4:])):
            summary[label]={}
            for metric in ("oracleWallNs","programMaxRssKiB"):
                deltas=[b[metric]-a[metric] if a["mode"]=="base" else a[metric]-b[metric] for a,b in group]
                summary[label][metric]=stats(deltas)
        results[case]={"warmup":warmup,"pairs":pairs,"candidateMinusBase":summary}
        print("Verified pairs",case,flush=True)
    save(DEST/"o7-validation-pairs.json",{"format":"AURA.O7.ValidationPairs/1","base":BASE,
         "scope":"Independent RX/relocation and archived-source-range diagnostic, including readelf subprocesses. "
                 "R16 is timed separately since an early rejection is different work. Program resident high-water "
                 "in KiB is reported by GNU time on unobstructed client execution.","cases":results})


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation",choices=("current","variants","retained","negative","generics","paired","q4-parent"))
    options=parser.parse_args()
    if options.operation=="current":
        current()
    elif options.operation=="negative":
        negative()
    elif options.operation=="retained":
        variants(True)
    elif options.operation=="generics":
        generics()
    elif options.operation=="paired":
        paired()
    elif options.operation=="q4-parent":
        q4_parent()
    else:
        variants()
