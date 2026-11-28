"""W5 release audit. Run from the repository using python3 -B -m w5.tests.release."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import json
import platform

from w5.driver import implementation
from w5.elf import inspect_image
from w5.support import Fault, HERE, ROOT, attest, bounded, parse, sha
from w5.verification import verify_build

PROGRAMS=("A-hello","B-arithmetic","C-branch","D-loop","E-functions","F-modules","G-arrays","H-records",
          "I-ownership","J-errors","K-memory","L-external")
NUMERIC=("pairs","first","words")
TESTS=HERE/"tests"
ARTIFACTS=HERE/"artifacts"


def require(valid,detail):
    if not valid:
        raise AssertionError(detail)


def relative(p):
    return p.relative_to(ROOT).as_posix()


def load_report(name):
    path=TESTS/(name+"-results.json")
    raw=bounded(path)
    value=parse(raw)
    require(value["status"]=="Accepted",f"{path.name} status")
    return value,sha(raw)


def inventory():
    programs,_=load_report("program")
    numeric,_=load_report("numeric")
    relay,_=load_report("relay")
    require(set(programs["programs"])==set(PROGRAMS),"A–L suite coverage")
    nums={r["name"]:r for r in numeric["projects"]}
    require(set(nums)==set(NUMERIC),"numeric suite coverage")
    rows=[]
    def add(name,src,exe,identity):
        rows.append((name,relative(src),relative(exe),identity["buildID"],identity["revision"],identity["artifactHash"]))
    for n in PROGRAMS:
        entry=programs["programs"][n]
        add(n,HERE/"examples"/(n+".cj1"),ARTIFACTS/"programs"/n/n,entry["provenance"])
        if n=="F-modules":
            rev=entry["reverseObjectOrder"]
            add("F-reversed",HERE/"examples"/(n+".cj1"),ARTIFACTS/"programs"/n/"reversed"/n,
                {**rev,"revision":entry["provenance"]["revision"]})
    for n in NUMERIC:
        rec=nums[n]
        add("numeric-"+n,HERE/"examples/numeric"/(n+".cj1"),ARTIFACTS/"numeric"/n/"program",
            {**rec,"artifactHash":"sha256:"+rec["elfSHA256"]})
    add("relay-hosted",HERE/"examples/relay-hosted.cj1",ARTIFACTS/"relay-hosted/app",relay["hostedChild"])
    require(len(rows)==17,"expected seventeen independent products")
    return rows


def audit(spec):
    name,src,exe,build_id,revision,artifact=spec
    path=ROOT/exe
    side=Path(str(path)+".manifest.json")
    folder=Path(str(path)+".build")
    result={"name":name,"source":src,"manifest":relative(side),"elf":exe}
    try:
        source=bounded(ROOT/src)
        package=parse(source)
        raw=bounded(path)
        manifest=bounded(side)
        m=parse(manifest)
        require(m["implementation"]==implementation(),"current production bytes")
        require(package["revisionID"]==m["revision"]==revision and package["revision"]["root"]==m["root"],
                "package snapshot matches manifest and recorded process run")
        require(m["artifactHash"]==sha(raw)==artifact and m["buildID"]==build_id,"on-disk ELF matches the recorded observation")
        closure=bounded(folder/"sources.json")
        require(sha(closure)==m["sourceHash"] and package in parse(closure),"selected package matches retained source closure")
        for field,digest in m["intermediates"].items():
            require(sha(bounded(folder/field))==digest,"retained intermediate "+field)
        proof=verify_build(side,expected_build_id=build_id,expected_revision=revision)
        require(proof["recompiled"] and proof["status"]=="Accepted" and proof["artifactHash"]==artifact,
                "new independent rebuild against pinned source and on-disk binary")
        info=inspect_image(raw)
        v=parse(bounded(folder/"elf-validation.json"))
        require(info==v["image"] and v["linked"]==m["link"],"stored ELF validation equals actual image")
        require(v["w4"]["status"]==v["partition"]["status"]=="Accepted","whole-object decoder and split proofs")
        require(v["partition"]["wholeObjectHash"]==v["w4"]["objectHash"],"same accepted W4 object")
        require(set(m["objectOrder"])==m["objects"].keys(),"all ET_RELs participated in linking")
        require(len(m["link"]["objects"])==len(m["objects"]) and
                all(m["objects"][n]=="sha256:"+digest for n,digest in m["link"]["objects"].items()),
                "ET_REL object digests agree with the link proof")
        start=info["symbols"]["_start"]
        seg=[(s["type"],s["flags"]) for s in info["segments"]]
        require(seg==[("PT_LOAD",5),("PT_LOAD",4),("PT_GNU_STACK",6)] and
                info["entry"]==start["address"]==m["link"]["elfEntry"]==0x400000,"entry and segment policy")
        result.update(status="Accepted",revision=revision,root=m["root"],artifactHash=artifact,buildID=build_id,
                      manifestHash=sha(manifest),sourceFileHash=sha(source),recompiled=True,
                      elfType=info["type"],elfClass=info["class"],machine=info["machine"],segments=seg,
                      objectCount=len(m["objects"]),symbolCount=m["link"]["symbolsVerified"],
                      relocationCount=len(m["link"]["relocations"]),verifiedBytes=m["link"]["verifiedBytes"],
                      stages=m["validation"],proof=relative(folder/"elf-validation.json"))
    except Fault as exc:
        result.update(exc.report())
    except (KeyError,OSError,ValueError,AssertionError) as exc:
        result.update(status="Unknown" if isinstance(exc,OSError) else "Rejected",diagnostic=str(exc))
    return result


def rebuild(jobs):
    specs=inventory()
    if jobs==1:
        rows=[audit(spec) for spec in specs]
    else:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            rows=list(pool.map(audit,specs))
    return {r["name"]:r for r in rows}



def linked_manifest(row):
    return parse(bounded(ROOT/row["manifest"]))


def observe_again(rows, programs, numbers):
    import subprocess
    from tempfile import TemporaryFile
    from w5.tests import numeric
    from w5.tests.program_cases import CASES
    outputs={}
    for name,row in rows.items():
        if row["status"]!="Accepted":
            continue
        exe=ROOT/row["elf"]
        if name.startswith("numeric-"):
            key=name.split("-",1)[1]
            sample=numbers[key]
            expected=bounded(ROOT/sample["stdout"])
            require(sha(expected)=="sha256:"+sample["stdoutSHA256"],"retained native numeric stdout "+key)
            require(sha(bounded(ROOT/sample["source"]))=="sha256:"+sample["sourceSHA256"],"numeric source provenance")
            oracle={"pairs":numeric.check_pairs,"first":numeric.check_first,"words":numeric.check_words}[key](expected)
            require(all(sample[k]==v for k,v in oracle.items()),"numeric stdout vs independent arithmetic "+key)
            rc=0
        elif name=="relay-hosted":
            rc,expected=17,b""
        else:
            key="F-modules" if name=="F-reversed" else name
            rc,expected,_,_=CASES[key]
            record=programs[key]
            observed=record["reverseObjectOrder"]["output"] if name=="F-reversed" else record["observation"]
            require(observed["exitCode"]==rc and observed["stdoutHex"]==expected.hex() and not observed["stderrHex"],
                    "expected output vs original observation "+name)
            require(record["provenance"]["sourceSHA256"]==row["sourceFileHash"],"source digest for "+name)
        with TemporaryFile() as stdout:
            process=subprocess.run([str(exe)],cwd=exe.parent,env={},stdin=subprocess.DEVNULL,stdout=stdout,
                                   stderr=subprocess.PIPE,timeout=45)
            stdout.seek(0)
            actual=stdout.read()
        require((process.returncode,actual,process.stderr)==(rc,expected,b""),"fresh native process "+name)
        outputs[name]={"exitCode":rc,"stdoutBytes":len(actual),"stdoutSHA256":sha(actual),"stderrHex":""}
    return outputs


def matrix(rows,reports,observations,baseline):
    p=reports["program"]["programs"]
    ns={r["name"]:r for r in reports["numeric"]["projects"]}
    s=reports["snapshot"]
    r=reports["relay"]
    integ=reports["integration"]
    repro=integ["reproducibility"]
    damage=integ["damage"]
    host=p["L-external"]["hostConditions"]
    abi=p["F-modules"]["abi"]
    complete=len(rows)==17 and all(row["status"]=="Accepted" for row in rows.values())
    derived=r["hostedChild"]
    programs=set(PROGRAMS)
    evidence={
        "builds":"w5/tests/results.json#/products", "launch":"w5/tests/results.json#/nativeRuns",
        "p":"w5/tests/program-results.json#/programs","n":"w5/tests/numeric-results.json#/projects",
        "s":"w5/tests/snapshot-results.json","h":"w5/tests/relay-results.json","i":"w5/tests/integration-results.json",
        "F":"w5/tests/program-results.json#/programs/F-modules","J":"w5/tests/program-results.json#/programs/J-errors",
        "L":"w5/tests/program-results.json#/programs/L-external","base":"w4/manifest.json"}
    items=[]
    def criterion(n,title,ok,check,refs):
        items.append({"id":n,"criterion":title,"status":"Accepted" if ok else "Rejected","check":check,
                      "evidence":[evidence[k] for k in refs]})

    criterion(1,"Единый Compiler Driver",complete and "verified run via CLI" in repro["tests"],
              "17 released artifacts rebuilt through the public driver; CLI build/run recorded","builds i".split())
    stages={"frontend","sir","oir","mir","assembly","etRel","linkedELF","provenance"}
    criterion(2,"Сквозной путь W1–W4",complete and all(set(x["stages"])==stages and
              set(x["stages"].values())=={"Accepted"} for x in rows.values()),"W1–W4 and output admission succeeded in each pinned rebuild",["builds","h"])
    criterion(3,"Один закреплённый снимок",complete and s["selectedRevision"]!=s["newHEAD"] and
              s["invalidRoot"]=="InvalidManifest","Changed real HEAD after loading; previous revision retained; invalid root rejected",["s","builds"])
    criterion(4,"Интеграция GNU as",complete and all("GNU assembler" in linked_manifest(v)["tools"]["as"]["version"] for v in rows.values()),
              "Pinned GNU as and object digests rechecked during seventeen rebuilds",["builds","i"])
    criterion(5,"Интеграция GNU ld",complete and all("GNU ld" in linked_manifest(v)["tools"]["ld"]["version"] for v in rows.values()),
              "Replayed recorded static GNU ld invocation and ordered inputs",["builds","F"])
    criterion(6,"Файлы ET_REL",complete and all(v["objectCount"]>=2 for v in rows.values()) and r["original"]["stage"]=="ET_REL",
              "Validated whole W4 object, split modules and separate startup object",["builds","h"])
    criterion(7,"Разрешение символов",complete and all(v["symbolCount"]>2 for v in rows.values())
              and damage["additional"]["missing-symbol"]["exit"]!=0 and damage["additional"]["duplicate-symbol"]["exit"]!=0,
              "Matched linked symbol extents and rejected missing and duplicate input definitions",["builds","i"])
    criterion(8,"Релокации",complete and all(v["relocationCount"]>0 for v in rows.values())
              and {x["case"] for x in damage["partition"]}>={"split-relocation-target","object-addend"},
              "Displacements checked as S+A−P against all object records; retarget and bad addend rejected",["builds","i","F"])
    criterion(9,"Создание ELF64",complete and all((v["elfClass"],v["machine"])==("ELF64","EM_X86_64") for v in rows.values()),
              "Read actual ELF headers, not linker logs",["builds"])
    criterion(10,"Профиль Linux x86-64",complete and all(v["elfType"]=="ET_EXEC" for v in rows.values()),
              "Verified ELF64 static segment layout, permissions, section extents and entry",["builds","i"])
    criterion(11,"Точка входа",complete and all(linked_manifest(v)["link"]["elfEntry"]==0x400000 for v in rows.values()),
              "_start agrees with e_entry and the hidden provenance label",["builds","p"])
    criterion(12,"Runtime Bootstrap",complete and len(observations)==17,
              "Exact bootstrap bytes and direct call to the selected AURA entry; independent process exits",["builds","launch"])
    criterion(13,"ELF запускается без Python",complete and len(observations)==17,
              "ET_EXEC, no interpreter or dynamic section, direct absolute-path launches with empty environment",["builds","launch"])
    criterion(14,"Отдельный процесс",len(observations)==17,
              "17 new Linux process exits collected with stdin /dev/null and an empty environment",["launch","p","n","h"])
    criterion(15,"Наблюдение непосредственно из ELF",len(observations)==17 and observations["J-errors"]["stdoutBytes"]==6,
              "Captured process exit and stdout/stderr and compared exact output with the specified oracle",["launch","p","n","h"])
    criterion(16,"Межмодульные вызовы",complete and [x["kind"] for x in abi["argumentABI"]]==["register"]*6+["stack"]*3
              and len(abi["liveAcross"])==2 and observations["F-modules"]==observations["F-reversed"],
              "Two module objects, nine-argument ABI, live value across calls, both actual ld input orders",["F","launch"])
    criterion(17,"Статические данные",s["zeroConstant"]=={"bytes":"00000000","nativeExit":71} and
              complete and any(x["kind"]=="R_X86_64_PC32" and x["symbol"].startswith("aura_d_")
                               for x in linked_manifest(rows["K-memory"])["link"]["relocations"])
              and observations.get("K-memory",{}).get("exitCode")==199,
              "Zero-initialized constant read in snapshot test and relocated read-only data in K",["s","p","builds"])
    criterion(18,"Result в самостоятельном процессе",p["J-errors"]["expected"]["handledErrors"]==["Overflow","Underflow","Bounds"]
              and p["J-errors"]["effects"]["orderedPacketsHex"]==["4f00","5500","4200"] and observations.get("J-errors",{}).get("exitCode")==43,
              "Observed three distinct handled Result tags in order, then exit 43",["J","n","launch"])
    criterion(19,"Числовая семантика",all("numeric-"+k in observations for k in NUMERIC) and ns["pairs"]["cases"]==3*256**2
              and ns["first"]["cases"]==256 and ns["first"]["counts"]=={"ok":127,"mul":128,"sub":1}
              and ns["words"]["w0Vectors"]==13 and ns["words"]["sampledAdditional"]==20,
              "Rechecked all observed U8 add/sub/mul pairs, first-failure oracle and 33 finite U32 vectors",["n","launch"])
    success=p["L-external"]["effects"]["orderedPacketsHex"]
    criterion(20,"Внешние эффекты",len(success)==2 and len(bytes.fromhex(success[0]))==4097 and success[1]=="5700"
              and host["short"]["exitCode"]==24 and host["short"]["stdoutHex"]==success[0][:8192]
              and host["closed"]["exitCode"]==host["ignoredSIGPIPE"]["exitCode"]==25
              and host["defaultSIGPIPE"]["signal"]=="SIGPIPE","Checked ordered write transactions, 4096-byte prefix, error and both SIGPIPE dispositions",["L","J","launch"])
    expected_faults=("ELFMagic","ELFClass","ELFMachine","ELFEntry","ELFSegment","ELFSegmentSize","ELFPermissions",
                     "ELFSectionTable","ELFRelocation","ELFTextMismatch","ELFRodataMismatch","ProvenanceMismatch",
                     "ArtifactHashMismatch","ELFMissingSymbol")
    diagnostics=[x["diagnostic"] for x in sorted(damage["cases"],key=lambda x:x["id"])]
    rejected=diagnostics==list(expected_faults) and [x["id"] for x in damage["cases"]]==list(range(1,15))
    criterion(21,"Независимая ELF Validation",complete and rejected and damage["restored"]["status"]=="Accepted",
              "Binary parser and object comparison admitted originals; fourteen specified corruptions diagnosed",["i","builds"])
    criterion(22,"Происхождение из Build Manifest",complete and all(v["recompiled"] for v in rows.values()),
              "Fresh source-based recompilation validated all manifests, embedded BuildID and exact executable bytes",["builds","h"])
    criterion(23,"Полный конвейер всех A–L",programs<=observations.keys() and all(
              observations[k]["exitCode"]==p[k]["expected"]["exitCode"] for k in PROGRAMS),
              "All twelve independent programs rebuilt and ran against their declared results",["p","launch","builds"])
    criterion(24,"Положительные сценарии",complete and all(x["status"]=="Accepted" for x in reports.values())
              and len(observations)==17 and derived["nativeProcess"]["exit"]==17,
              "A–L, numeric suites, changed HEAD, sealed relay and distinctly identified hosted child",["p","n","s","h","i","launch"])
    criterion(25,"Отрицательные сценарии",rejected and all(x["diagnostic"]==x["expected"] for x in damage["partition"])
              and all(damage["additional"][n]["status"]=="Unknown" for n in ("missing-proof","resource-limit"))
              and r["original"]["directHostedBuild"]["diagnostic"]["code"]=="HostedEntrySignature",
              "Fourteen specified outcomes; ET_REL and linker errors, missing evidence and original relay ABI",["i","s","h"])
    twin=repro["allThreeIdentical"]
    f=rows["F-modules"]
    k=rows["K-memory"]
    currentRepro=(complete and repro["buildID"]==f["buildID"] and damage["restored"]["buildID"]==k["buildID"] and
                  twin=={**linked_manifest(f)["intermediates"],"ELF":f["artifactHash"],"manifest":f["manifestHash"]})
    criterion(26,"Воспроизводимость",currentRepro and len(set(repro["seeds"]))==3 and repro["verified"]["recompiled"]
              and repro["reversedLd"]["sameByFile"]["ELF"] is False and observations["F-modules"]==observations["F-reversed"],
              "Three clean builds equal including manifest; changed linker-order inputs preserve observed outputs",["i","F","builds"])
    criterion(27,"Неизменность W0–W4",baseline==integ["baseline"] and r["original"]["expected"]==r["original"]["measured"]
              and len(r["original"]["measured"])==6,
              "Rehashed sealed baseline and checked all six original relay identities",["base","h","i"])
    complete_metrics=all(all(m[k]>0 for k in ("driverMs","assemblerMs","linkerMs","elfBytes","objectBytes",
                         "peakCompilerKiB","independentRebuildMs","launchAndExitMs")) for m in integ["metrics"].values())
    criterion(28,"Передача W6",all(r["status"]=="Accepted" for r in items) and complete_metrics,
              "Current sources, full retained IR/assembly/objects, 17 verified ELF/manifest pairs, measured resource observations",["builds","i","s","h"])
    return items



def evaluate(rows):
    reports={}
    inputs={}
    for name in ("program","numeric","snapshot","integration","relay"):
        reports[name],digest=load_report(name)
        inputs[relative(TESTS/(name+"-results.json"))]=digest
    for name,src,exe,bid,rev,artifact in inventory():
        row=rows[name]
        if row["status"]=="Accepted":
            require((row["buildID"],row["revision"],row["artifactHash"])==(bid,rev,artifact),"fresh evidence "+name)
            require(sha(bounded(ROOT/exe))==artifact and sha(bounded(ROOT/row["manifest"]))==row["manifestHash"]
                    and sha(bounded(ROOT/src))==row["sourceFileHash"],"product changed during audit: "+name)
    baseline=attest()
    production=implementation()
    require(production==reports["program"]["implementation"],"programs use the final production sources")
    for r in rows.values():
        if r["status"]=="Accepted":
            require(linked_manifest(r)["implementation"]==production,"all products use the same implementation")
    observations=observe_again(rows,reports["program"]["programs"],{p["name"]:p for p in reports["numeric"]["projects"]})
    criteria=matrix(rows,reports,observations,baseline)
    require([r["id"] for r in criteria]==list(range(1,29)),"W5 criterion coverage")
    require(all(sha(bounded(ROOT/path))==digest for path,digest in inputs.items()),"test reports changed during release audit")
    good=all(r["status"]=="Accepted" for r in criteria)
    return {"format":"AURA.W5.Acceptance/1","status":"Accepted" if good else "Rejected",
            "command":"python3 -B -m w5.tests.release --jobs 2",
            "environment":{"distro":platform.freedesktop_os_release()["PRETTY_NAME"],"kernel":platform.release(),
                           "machine":platform.machine(),"python":platform.python_version()},
            "scope":"Current frozen Core0 toolchain and sources, hosted Linux x86-64 ELF, finite program and numeric suites",
            "counts":{"criteriaAccepted":sum(r["status"]=="Accepted" for r in criteria),"criteria":len(criteria),
                      "independentRebuilds":sum(r["status"]=="Accepted" for r in rows.values()),"nativeRuns":len(observations)},
            "baseline":baseline,"production":production,"testReports":inputs,"criteria":criteria,
            "products":rows,"nativeRuns":observations}


def save(report,path):
    path.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps({"status":report["status"],"counts":report.get("counts"),
                      "failed":[r["id"] for r in report.get("criteria",[]) if r["status"]!="Accepted"]}))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs",type=int,choices=(1,2),default=2)
    parser.add_argument("--report",type=Path,default=TESTS/"results.json")
    args=parser.parse_args()
    try:
        report=evaluate(rebuild(args.jobs))
    except (Fault,OSError,ValueError,KeyError,AssertionError) as exc:
        status=exc.status if isinstance(exc,Fault) else "Unknown" if isinstance(exc,OSError) else "Rejected"
        report={"format":"AURA.W5.Acceptance/1","status":status,"diagnostic":str(exc)}
    save(report,args.report)
    return int(report["status"]!="Accepted")


if __name__=="__main__":
    raise SystemExit(main())

