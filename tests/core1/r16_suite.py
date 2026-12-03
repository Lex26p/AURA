"""Qualify the five released applications through the public compiler and staged verifier."""
import argparse
import errno
import json
import os
from pathlib import Path
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from allocation_contracts import ROOT, load, sha
from allocation_package import canonical, check_build_id, digest, write_archive
from r14_abi import prepare as c_provider
from r14_elf import run_loader
from r14_release import sample as r14_sample
from r15_scheduler import run_case as scheduler_case
from r12_types import model as aggregate_model
import r12_types
from r13_manager import Run as RegionRun, file_bytes
from r15_atomics import matrix as atomic_model, machine_code
from r15_worker_failure import deny_thread_creation


EVIDENCE = ROOT / "evidence/core1"
OUTPUT = ROOT / "build/core1/r16/qualification"
BASELINE = "805ad02e1814b74046586d25bca7bccd0283cfb0"
PROJECTS = {
    "physical": (11, "examples/physical-memory/project.cj1"),
    "virtual": (12, "examples/virtual-memory/project.cj1"),
    "regions": (13, "examples/memory-regions/project.cj1"),
    "elf": (14, "examples/elf64-loader/project.cj1"),
    "scheduler": (15, "examples/process-scheduler/project.cj1"),
}
CONTRACT_FILES = {"semantic-plan.json", "sir.json", "lowering-map.json", "native-control.json",
                  "native-machine.json", "provenance.json", "resolved.cj1", "input-project.cj1",
                  "structured.s", "structured.o", "runtime-link.json"}


def cli(*args, seed=11):
    p = subprocess.run(["sh", ROOT/"aura", *args], capture_output=True, timeout=600,
                       env={**os.environ, "LC_ALL":"C", "PYTHONHASHSEED":str(seed)})
    if p.returncode or p.stderr:
        raise AssertionError((list(map(str,args)), p.returncode, p.stderr.decode(), p.stdout.decode()[:2400]))
    report = json.loads(p.stdout)
    assert report["status"] == "Accepted", report
    return report


def inspect_image(image):
    raw = image.read_bytes()
    ident, kind, cpu, version, entry, phoff, _, _, _, width, count = struct.unpack_from("<16sHHIQQQIHHH",raw)
    assert ident[:7] == b"\x7fELF\x02\x01\x01" and (kind,cpu,version,width)==(2,62,1,56)
    segments = [struct.unpack_from("<II6Q",raw,phoff+i*width) for i in range(count)]
    loads = [(flags,addr,mem) for typ,flags,off,addr,_,file,mem,_ in segments if typ==1]
    assert all(not (rights&2 and rights&1) for rights,_,_ in loads)
    assert any(rights&1 and start<=entry<start+size for rights,start,size in loads)
    assert not any(s[0] in (2,3) for s in segments)
    assert [s[1] for s in segments if s[0]==0x6474e551] == [6]
    header = subprocess.check_output(["readelf","-hW",image],env={**os.environ,"LC_ALL":"C"},text=True)
    assert "Advanced Micro Devices X86-64" in header and f"0x{entry:x}" in header
    return {"entry":entry, "loadPermissions":[r for r,_,_ in loads], "executableStack":False}


def run_words(image, words, width):
    data = struct.pack(f"<{len(words)}Q",*words)
    run = subprocess.run([image],input=data,capture_output=True,timeout=45)
    assert not run.stderr and run.returncode==0,(image,run.returncode,run.stderr)
    replies = [list(row) for row in struct.iter_unpack(f"<{width}Q",run.stdout)]
    return {"exit":run.returncode,"inputWords":words,"replies":replies}


def control(name,image,work,prior):
    if name in ("physical","virtual","regions"):
        if name=="regions":
            old=prior["archivedAutomaticCleanup"]
            expected={"exit":old["exit"],"inputWords":old["input"],"replies":old["replies"]}
        else:
            expected=prior["archivedRun"]
        result=run_words(image,expected["inputWords"],len(expected["replies"][0]))
        assert result==expected,name
        if name=="regions":
            failures=load(EVIDENCE/"r13-manager.json")["cases"]
            failed=RegionRun(image,work,length=1<<32,limit=64<<20)
            failed.event(2,"OutOfMemory",0,errno.ENOMEM)
            failed.closed()
            assert canonical(failed.receipt())==canonical(failures["mmap-enomem"])
            pending=failures["failure-before-file-disposes-map"]
            region_file=work/"region.bin"
            region_file.write_bytes(file_bytes())
            mode,length,resize,seed,alignment,provider,file_provider,offset=pending["request"]
            blocked=RegionRun(image,work,mode=mode,length=length,resize=resize,seed=seed,
                              alignment=alignment,provider=provider,file_provider=file_provider,offset=offset)
            assert canonical(blocked.receipt())==canonical({k:pending[k] for k in ("request","exit","events")})
            assert sha(region_file)=="sha256:"+pending["fileAfter"]
            result.update(mmapENOMEM=failed.receipt(),borrowedAndPendingRelease=blocked.receipt())
        return result
    if name=="elf":
        fixture=EVIDENCE/"r14-elf-inputs.zip"
        reference=load(EVIDENCE/"r14-elf.json")
        assert sha(fixture)==reference["inputArchive"]
        with ZipFile(fixture) as z:
            data=z.read("ok/sections.o")
        rel=run_loader(image,work,data)
        assert rel==reference["acceptedImages"]["object"] and len(rel["patchedWords"])==7
        return {"input":digest(data),"archive":sha(fixture),"response":rel}
    current=scheduler_case(image,work,63,2,3_000_000)
    old=next(c for c in load(EVIDENCE/"r15-scheduler.json")["runs"] if c["workers"]==2)
    stable=("workers","tasks","registrations","published","pendingRetried","producerConsumerInterleaved",
            "earlySignalsCoalesced","cancelWithActiveParcel","resourceHandlesClosed","pageScores",
            "elfAllocatedSectionBytes","negativeResults")
    assert all(current[k]==old[k] for k in stable)
    return {**{k:current[k] for k in stable},"observedParallel":bool(current["overlappingTasks"]),
            "cpuNanoseconds":current["cpuNanoseconds"],"intervalUnionNanoseconds":current["intervalUnionNanoseconds"],
            "cancelCompleteOutcome":current["cancelCompleteJoinedRace"]}


def input_files(project):
    inputs={"project":project}
    resolved=[]
    original=load(project)
    for row in original["modules"]:
        if "source" in row:
            key=row["source"]; path=project.parent/key
        elif "example" in row:
            key="examples/"+row["example"]; path=ROOT/key
            assert sha(path)=="sha256:"+row["sha256"]
        else:
            resolved.append(row)
            continue
        inputs[key]=path
        resolved.append(load(path))
    return inputs,{**original,"modules":resolved}


def qualify(name,work,files):
    release,source=PROJECTS[name]
    previous=EVIDENCE/f"r{release}-build-manifest.json"
    prior=load(previous)
    old=prior if release<14 else prior["products"][name]
    project=ROOT/source
    files_in,resolved=input_files(project)
    image=OUTPUT/name/"program"
    a=cli("build",project,"--output",image)
    assert a["published"] and a["artifactHash"]==sha(image)
    sidecar=Path(str(image)+".manifest.json")
    m=load(sidecar)
    ir=Path(str(image)+".build")
    assert CONTRACT_FILES <= set(m["intermediates"])
    assert m["sourceFiles"]=={k:sha(v) for k,v in files_in.items()}
    if release==15:
        archive=EVIDENCE/"r15-products.zip"
        assert sha(archive)==prior["archive"]
        with ZipFile(archive) as z:
            old_sidecar=z.read(name+"/manifest.json")
        assert digest(old_sidecar)==old["manifest"]
        prior_sources=json.loads(old_sidecar)["sourceFiles"]
    else:
        prior_sources=old["sourceFiles"] if release<14 else old["sources"]
    assert m["sourceFiles"]==prior_sources
    assert (ir/"resolved.cj1").read_bytes()==canonical(resolved)
    assert (ir/"input-project.cj1").read_bytes()==project.read_bytes()
    plan=load(ir/"semantic-plan.json")
    checked=load(ir/"runtime-link.json")["consistency"]
    assert plan["format"]=="AURA.Core1.StructuredPlan/2"
    assert checked["functions"]==len(plan["functions"])
    assert checked["operations"]==sum(len(f["operations"]) for f in plan["functions"])
    assert m["buildID"]==a["buildID"] and m["artifactHash"]==sha(image)
    check_build_id(m,b"aura:core1-program:build:1\0")
    for path in files_in.values():
        files[path.relative_to(ROOT).as_posix()]=path.read_bytes()
    for key,pin in m["intermediates"].items():
        data=(ir/key).read_bytes()
        assert digest(data)==pin, (name,key)
        files[f"{name}/program.build/{key}"]=data
    files[f"{name}/program"]=image.read_bytes()
    files[f"{name}/program.manifest.json"]=sidecar.read_bytes()
    # A different output store cannot reuse the first immutable publication.
    repeated=work/"repeated"/"program"
    b=cli("build",project,"--output",repeated,seed=29)
    assert sha(repeated)==sha(image) and b["buildID"]==a["buildID"],(name,a,b)
    assert Path(str(repeated)+".manifest.json").read_bytes()==sidecar.read_bytes(),name
    repeated_ir=Path(str(repeated)+".build")
    assert all(sha(repeated_ir/k)==v for k,v in m["intermediates"].items())
    return {"source":source,"sources":m["sourceFiles"],"baselineReceipt":sha(previous),
            "baselineELF":old["elf"],"elf":sha(image),"byteIdenticalToPreviousELF":sha(image)==old["elf"],
            "buildID":m["buildID"],"manifest":sha(sidecar),"repeatedBuildID":b["buildID"],
            "intermediates":m["intermediates"],"compiler":m["compiler"],"hostProfile":m["hostProfile"],
            "consistency":m["consistency"],"nativeCoverage":checked,"image":inspect_image(image)}


def compatibility(work):
    prior=load(EVIDENCE/"r15-compatibility.json")
    inspected={}
    for path,pin in prior["inspected"].items():
        assert sha(ROOT/path)==pin
        inspected[path]=cli("inspect",ROOT/path)["profile"]
    out=work/"lookup"
    built=cli("build",ROOT/"examples/lookup.cj1","--output",out)
    old=next(c["observed"] for c in load(EVIDENCE/"r10-history.json")["cases"] if c["id"]=="core1-r2")
    run=subprocess.run([out],capture_output=True,timeout=30)
    assert (run.returncode,run.stdout.hex(),run.stderr.hex())==(old["exit"],old["stdoutHex"],old["stderrHex"])
    ir=Path(str(out)+".build")
    stages={k:sha(ir/k) for k in ("module.sir","carrier.cj1","backend.sir","module.oir","module.mir","module.s")}
    archive=EVIDENCE/"products.zip"
    assert sha(archive)=="sha256:"+(EVIDENCE/"products.sha256").read_text().split()[0]
    with ZipFile(archive) as z:
        original=json.loads(z.read("program/lookup.manifest.json"))
        for key,pin in stages.items():
            assert digest(z.read("program/ir/"+key))==original["intermediates"][key]==pin,key
    return {"inspected":inspected,"r2":{"elf":sha(out),"buildID":built["buildID"],"exit":run.returncode,
                                        "releaseArchive":sha(archive),"archivedBackendStages":stages}}


def boundary_samples(work):
    results={}
    # Reuse released test programs: one positive execution each; no new dialect.
    for name,make in (("aggregate",aggregate_model),("atomic",atomic_model)):
        project,expected=make()
        source=work/(name+".cj1")
        source.write_text(json.dumps(project))
        out=work/name
        built=cli("build",source,"--output",out)
        cli("verify",out,"--source",source)
        words=run_words(out,[0] if name=="aggregate" else [],1)
        assert [r[0] for r in words["replies"]]==expected
        result={"buildID":built["buildID"],"elf":sha(out),"observations":len(expected),"source":sha(source)}
        if name=="aggregate":
            probe=next(f for f in load(Path(str(out)+".build")/"semantic-plan.json")["functions"] if f["id"]=="roundTrip")
            assert probe["result"]=="Array<Array<PageEntry,512>,9>"
            result.update(aggregateBytes=36864,preservedLastField=303)
            with patch.object(r12_types,"OUT",work):
                result["independentCLayout"]=r12_types.c_interop(out)
            traps={}
            for mode in range(1,8):
                bad=subprocess.run([out],input=struct.pack("<Q",mode),capture_output=True,timeout=30)
                assert bad.returncode==70 and not bad.stdout and not bad.stderr,mode
                traps[mode]=bad.returncode
            result["checkedArithmeticTraps"]=traps
        else:
            result["disassembly"]=machine_code(out)
        results[name]=result
    source=ROOT/"examples/system-machine/bridge.cj1"
    provider=c_provider(work/"provider")
    out=work/"bridge"
    built=cli("build",source,"--output",out,"--ffi-provider",provider)
    cli("verify",out,"--source",source,"--ffi-provider",provider)
    expected=load(EVIDENCE/"r14-abi.json")["runs"]
    for mode in (0,2):
        p=subprocess.run([out],input=struct.pack("<Q",mode),capture_output=True,timeout=30)
        values=[w for w, in struct.iter_unpack("<Q",p.stdout)]
        assert not p.stderr and (p.returncode,values)==(expected[str(mode)]["exit"],expected[str(mode)]["words"])
    results["foreign"]={"buildID":built["buildID"],"elf":sha(out),"provider":sha(provider),
                        "providerObject":sha(provider.parent/"provider.o"),"normal":expected["0"],"corruptedCallee":expected["2"]}
    for name,file in (("machine","instructions.cj1"),("startup","freestanding.cj1")):
        out=work/name
        source=ROOT/"examples/system-machine"/file
        built=cli("build",source,"--output",out)
        observed=r14_sample(name,out,work)
        results[name]={"buildID":built["buildID"],"elf":sha(out),"observed":observed}
    source=ROOT/"examples/concurrency/atomic-places.cj1"
    image=work/"worker-admission"
    built=cli("build",source,"--output",image)
    denied=subprocess.run([image],preexec_fn=deny_thread_creation,capture_output=True,timeout=15)
    words=[w for w, in struct.iter_unpack("<Q",denied.stdout)]
    assert denied.returncode==0 and not denied.stderr and words==[errno.EAGAIN,0,0]
    results["workerCreationFailure"]={"elf":sha(image),"buildID":built["buildID"],"words":words}
    return results


def rebuild(name,work):
    (work/name).mkdir()
    contents={}
    try:
        product=qualify(name,work/name,contents)
    except Exception as error:
        print("Rejected",name,str(error),flush=True)
        raise
    print("Rebuilt twice",name,product["buildID"],flush=True)
    return name,product,contents


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only",choices=[*PROJECTS,"boundaries","compatibility"],
                        help="rerun this qualification without replacing the full release evidence")
    only=parser.parse_args().only
    products,files={},{}
    with TemporaryDirectory() as tmp, TemporaryDirectory(dir=EVIDENCE) as evidence_tmp:
        work,staging=Path(tmp),Path(evidence_tmp)
        if only:
            if only=="boundaries":
                print(json.dumps(boundary_samples(work),sort_keys=True))
            elif only=="compatibility":
                print(json.dumps(compatibility(work),sort_keys=True))
            else:
                name,product,_=rebuild(only,work)
                release,source=PROJECTS[name]
                image=OUTPUT/name/"program"
                cli("verify",image,"--source",ROOT/source,"--build-id",product["buildID"])
                print(json.dumps(control(name,image,work/name,load(EVIDENCE/f"r{release}-build-manifest.json"))))
            return
        with ThreadPoolExecutor(max_workers=2) as workers:
            for name,product,contents in workers.map(rebuild,PROJECTS,[work]*len(PROJECTS)):
                products[name]=product
                for key,data in contents.items():
                    assert key not in files or files[key]==data,key
                    files[key]=data
        archive=staging/"r16-products.zip"
        write_archive(archive,files)
        with ZipFile(archive) as z:
            assert z.testzip() is None and set(z.namelist())==set(files)|{"SHA256SUMS"}
            assert z.read("SHA256SUMS").decode().splitlines()==[digest(z.read(k))[7:]+"  "+k for k in sorted(files)]
            unpacked=work/"extracted"
            z.extractall(unpacked)
            for name,(release,source) in PROJECTS.items():
                image=unpacked/name/"program"
                item=z.getinfo(f"{name}/program")
                image.chmod((item.external_attr>>16)&0o777)
                assert sha(image)==products[name]["elf"]
                verified=cli("verify",image,"--source",unpacked/source,"--build-id",products[name]["buildID"])
                assert verified["artifactHash"]==sha(image) and verified["buildID"]==products[name]["buildID"],name
                products[name]["independentVerification"]=verified
                products[name]["observed"]=control(name,image,work/name,load(EVIDENCE/f"r{release}-build-manifest.json"))
                print("Verified and executed extracted ELF",name,flush=True)
        compat=compatibility(work)
        checks=boundary_samples(work)
        controls={name:sha(Path(__file__).with_name(name+".py")) for name in (
            "r12_types","r13_manager","r14_abi","r14_elf","r14_release","r15_atomics","r15_scheduler","r15_worker_failure")}
        result={"format":"AURA.Core1.CompilerConsistencyQualification/1","status":"Accepted","baseline":BASELINE,
                "target":"linux-sysv-amd64.aura-core1/1","release":"R16/1","products":products,
                "archive":sha(archive),"archiveBytes":archive.stat().st_size,"test":sha(Path(__file__)),
                "compatibility":compat,"boundaries":checks,"historicalTestSources":controls}
        record=staging/"r16-build-manifest.json"
        record.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        os.replace(archive,EVIDENCE/archive.name)
        os.replace(record,EVIDENCE/record.name)
    print("Accepted five public builds, repeated stage identities, extracted ELF controls and compatibility")


if __name__=="__main__":
    main()
