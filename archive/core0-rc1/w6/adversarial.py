"""Offline mutations of one owner-selected build and isolated validator failure trials."""
from contextlib import contextmanager
from copy import deepcopy
import os
from pathlib import Path
import platform
import resource
import signal
import struct
import tempfile
from unittest.mock import patch

from . import evidence, pipeline
from .common import BASE, ROOT, Issue, Snapshot, need, parse, sha, wire
from .provenance import NAME, trust, versions


def trial(name, stage, expected, code, check, **inputs):
    try:
        value = check()
        if isinstance(value, dict) and value.get("status") in ("Accepted", "Rejected", "Unknown"):
            verdict = value["status"]
            diag = (value.get("diagnostics") or [{}])[0]
            observed, detail = diag.get("code"), diag.get("detail")
        else:
            verdict, observed, detail = "Accepted", None, value
    except Issue as exc:
        verdict, observed, detail = exc.status, exc.code, exc.detail
    return dict(name=name, stage=stage, expected=expected, expectedCode=code,
                observed=verdict, code=observed, detail=detail,
                passed=(verdict, observed) == (expected, code), **inputs)


def finish(rows, **metadata):
    return dict(format="AURA.W6.Adversarial/1", status="Accepted" if all(r["passed"] for r in rows) else "Rejected",
                passed=sum(r["passed"] for r in rows), total=len(rows), rows=rows, **metadata)


def package(manifest_path, source):
    mp = pipeline.locate(manifest_path)
    snap = Snapshot()
    manifest = parse(snap.read(mp))
    exe = mp.with_name(mp.name[:-14])
    folder = exe.with_name(exe.name+".build")
    names = manifest["intermediates"]
    need(isinstance(names, dict) and len(names) <= 4096 and all(NAME.fullmatch(n) for n in names),
         "IntermediateName", "unrecognized intermediate")
    files = {name:snap.read(folder/name) for name in sorted(names)}
    raw = snap.read(source if source is not None else pipeline.external_source(manifest))
    image = snap.read(exe)
    snap.confirm()
    return manifest, files, raw, image


@contextmanager
def copied_build(folder, m, files, raw, image):
    manifest = folder/"selected.manifest.json"
    selected = folder/"owner.cj1"
    intermediate = folder/"selected.build"
    intermediate.mkdir()
    for name, content in files.items():
        (intermediate/name).write_bytes(content)
    manifest.write_bytes(wire(m))
    selected.write_bytes(raw)
    # Only a byte fixture; it has no executable permission.
    (folder/"selected").write_bytes(image)
    yield manifest, selected, intermediate


def mutate_build(manifest_path, source=None, *, baseline=None):
    from .image import read
    from .machine import check

    baseline = trust() if baseline is None else baseline
    m, files, raw, image = package(manifest_path, source)
    with tempfile.TemporaryDirectory(prefix="aura-w6-mutations-") as td:
        folder=Path(td)
        with copied_build(folder, m, files, raw, image) as (mp, src, artifacts):
            def validate(stage):
                return pipeline.validate(mp, source=src, stage=stage, fresh=True, baseline=baseline)
            base = validate("elf")
            if base["status"] != "Accepted":
                return dict(status=base["status"], format="AURA.W6.Adversarial/1", rows=[],
                            diagnostics=base["diagnostics"], prerequisite="unaltered selected build through ELF")
            rows=[]
            def file_trial(label, stage, path, changed, expected, code, **info):
                original=path.read_bytes()
                try:
                    if changed is None:
                        path.unlink()
                    else:
                        path.write_bytes(changed)
                    rows.append(trial(label,stage,expected,code,lambda:validate(stage),
                                      originalHash=sha(original),submittedHash=sha(changed) if changed is not None else None,
                                      **info))
                finally:
                    path.write_bytes(original)

            file_trial("truncated selected CJ1","frontend",src,b"{","Rejected","InvalidJSON")
            file_trial("other owner-selected revision","frontend",src,
                       wire(dict(parse(raw), revisionID="sha256:"+("0"*64))),"Rejected","SelectedRevision")
            file_trial("missing intermediate","oir",artifacts/"module.oir",None,"Unknown","EvidenceUnavailable")
            file_trial("changed SIR under original manifest","sir",artifacts/"module.sir",b"{}","Rejected","IntermediateIdentity")
            malformed = b"{"
            alt = deepcopy(m)
            alt["intermediates"]["module.oir"] = sha(malformed)
            mp.write_bytes(wire(alt))
            try:
                file_trial("truncated OIR with updated intermediate digest","oir",artifacts/"module.oir",
                           malformed,"Rejected","InvalidJSON")
            finally:
                mp.write_bytes(wire(m))

            def signed(stage, name, changed, label, expected):
                mm=deepcopy(m)
                mm["intermediates"][name]=sha(changed)
                if name in mm["objects"]:
                    mm["objects"][name]=sha(changed)
                if name == "module.s":
                    mm["assemblyHash"]=sha(changed)
                ff={**files,name:changed}
                rows.append(trial(label,stage,"Rejected",expected,lambda:check(stage,mm,ff,image),
                                  originalHash=sha(files[name]),submittedHash=sha(changed)))
            asm=files["module.s"]
            changed=asm.replace(b"    push rbp\n",b"    push rbx\n",1)
            need(changed!=asm,"MutationProfile","frame prologue")
            signed("assembly","module.s",changed,"assembly operand with updated digest","AssemblyInstruction")
            obj=bytearray(files["module.o"])
            sections,*_=read(bytes(obj),1)
            start=sections[".text"]["offset"]
            need(obj[start]==0x55,"MutationProfile","ET_REL prologue")
            obj[start]=0x53
            signed("object","module.o",bytes(obj),"object register with updated digest","MachineOperand")
            changed = bytearray(image)
            original_entry = struct.unpack_from("<Q",image,24)[0]
            struct.pack_into("<Q",changed,24,original_entry+1)
            for label, modified, code in (("damaged ELF magic",b"X"+image[1:],"MachineELFHeader"),
                                          ("changed ELF entrypoint",bytes(changed),"MachineEntry")):
                rows.append(trial(label,"elf","Rejected",code,lambda:check("elf",{**m,"artifactHash":sha(modified)},files,modified),
                                  originalHash=sha(image),submittedHash=sha(modified)))
            return finish(rows, revision=m["revision"], inputArtifactHash=sha(image), baselineValidationID=base["validationID"],
                          damagedImagesExecuted=0)


def robustness():
    from .decoder import decode
    from .harness import run
    fixture=ROOT/"w5/artifacts/programs/L-external/L-external.manifest.json"
    owner=ROOT/"w5/examples/L-external.cj1"
    baseline=trust()
    subject=mutate_build(fixture,owner,baseline=baseline)
    need(subject["status"]=="Accepted","MutationPrecondition",subject)
    rows=list(subject["rows"])
    with tempfile.TemporaryDirectory(prefix="aura-w6-resilience-") as td:
        folder=Path(td)
        store=folder/"evidence"
        def frontend(**opts):
            return pipeline.validate(fixture, source=owner, stage="frontend", baseline=baseline, **opts)
        first=frontend(store=store,fresh=True)
        need(first["status"]=="Accepted","RobustnessPrecondition",first["diagnostics"])
        old=first["inputKey"]
        vid=first["validationID"]
        def add(name, stage, status, code, action, **facts):
            rows.append(trial(name,stage,status,code,action,**facts))

        def cached():
            again=frontend(store=store)
            need(again["validationID"]==vid,"CacheReuse",again["validationID"])
            return {"inputKey":old,"validationID":vid}
        add("same inputs and criteria reuse the sealed report","cache","Accepted",None,cached)

        def changed_criteria():
            identity=versions()
            identity["criteriaVersion"] += "/trial"
            with patch("w6.pipeline.versions",return_value=identity):
                changed=frontend(store=store)
            need(changed["status"]=="Accepted" and changed["inputKey"]!=old and changed["validationID"]!=vid,
                 "CriteriaCacheIsolation","a changed criteria identity must miss the old index")
            return {"originalKey":old,"changedKey":changed["inputKey"],"testCondition":"synthetic criteria version only"}
        add("changed criteria preclude stale cache reuse","cache","Accepted",None,changed_criteria)

        def swapped():
            key="f"*64
            evidence.publish(store/"index"/(key+".json"),{"validationID":vid})
            evidence.reuse(store,key)
        add("old sealed verdict under an unrelated input key","cache","Rejected","StaleEvidence",swapped)
        def partial():
            half=folder/"partial"
            target=half/"reports"/(vid+".json")
            evidence.publish(target,first)
            need(evidence.reuse(half,old) is None,"PartialCache","unpublished index consulted")
            return {"completeReport":target.is_file(),"indexVisible":False}
        add("report present but index unpublished","publish","Accepted",None,partial)
        def missing_report():
            orphan=folder/"orphan"
            evidence.publish(orphan/"index"/(old+".json"),{"validationID":vid})
            evidence.reuse(orphan,old)
        add("index points to missing evidence","publish","Unknown","EvidenceUnavailable",missing_report)
        def damaged_report():
            corrupt=folder/"corrupt"
            evidence.publish(corrupt/"reports"/(vid+".json"),dict(first,criteriaVersion="tampered"))
            evidence.fetch(corrupt,vid)
        add("edited criteria in stored report under old validationID","cache","Rejected","DamagedEvidence",damaged_report)

        def killed_publish():
            target=store/"index"/(old+".json")
            before=target.read_bytes()
            pid=os.fork()
            if pid==0:
                try:
                    # Child stops after writing/fsync of the temporary file, before the target rename.
                    def terminate(*unused):
                        os.kill(os.getpid(),signal.SIGKILL)
                    with patch("w6.evidence.os.replace",side_effect=terminate):
                        evidence.publish(target,{"validationID":"0"*64})
                finally:
                    os._exit(78)
            _,wait_status=os.waitpid(pid,0)
            need(os.WIFSIGNALED(wait_status) and os.WTERMSIG(wait_status)==signal.SIGKILL and
                 target.read_bytes()==before and evidence.reuse(store,old)["validationID"]==vid,
                 "AtomicPublish","previous index must survive child interruption")
            return {"childSignal":signal.SIGKILL.value,"oldIndexHash":sha(before),"visibleIndexHash":sha(target.read_bytes()),
                    "retainedValidationID":vid}
        add("child dies before atomic index replacement","publish","Accepted",None,killed_publish)

        rotating=folder/"changing.cj1"
        rotating.write_bytes(owner.read_bytes())
        old_confirm=Snapshot.confirm
        def change_at_commit(snap):
            if rotating in snap.files:
                rotate=folder/"replacement.cj1"
                rotate.write_bytes(b"{}")
                os.replace(rotate,rotating)
            return old_confirm(snap)
        def race():
            with patch.object(Snapshot,"confirm",change_at_commit):
                return pipeline.validate(fixture,source=rotating,stage="frontend",store=store,baseline=baseline)
        add("source replaced during cache hit before confirmation","snapshot","Rejected","SnapshotChanged",race)
        def missing_tool():
            # Fault only discovery of the required executable, no changes to system tools or PATH.
            with patch("w6.provenance.shutil.which",return_value=None):
                return frontend(fresh=True)
        add("required inspection tool unavailable","tooling","Unknown","MissingTool",missing_tool)

        add("JSON nesting exceeds parser budget","parse","Unknown","ResourceLimit",
            lambda:parse(b"["*162+b"0"+b"]"*162),depth=162)
        add("binary operation count exceeds static budget","object","Unknown","ResourceLimit",
            lambda:decode(b"\xc3"*200001),instructions=200001)
        add("input larger than remaining snapshot memory allowance","snapshot","Unknown","ResourceLimit",
            lambda:Snapshot(budget=16).read(owner),maxInputBytes=16)
        def memory_pressure():
            def pressure(raw):
                raise MemoryError("injected allocator failure")
            with patch("w6.pipeline.parse",side_effect=pressure):
                return frontend(fresh=True)
        add("validator allocation failure via fault injector","snapshot","Unknown","ResourceOrIO",memory_pressure)
        def address_limit():
            pid=os.fork()
            if pid==0:
                try:
                    pages=int(Path("/proc/self/statm").read_text().split()[0])
                    limit=pages*os.sysconf("SC_PAGE_SIZE")+(8<<20)
                    resource.setrlimit(resource.RLIMIT_AS,(limit,limit))
                    try:
                        bytearray(64<<20)
                    except MemoryError:
                        os._exit(42)
                finally:
                    os._exit(77)
            _,status=os.waitpid(pid,0)
            need(os.WIFEXITED(status) and os.WEXITSTATUS(status)==42,"MemoryBudget","no allocation refusal")
            return {"requestedBytes":64<<20,"additionalAddressSpaceBytes":8<<20,"childExitAfterMemoryError":42}
        add("OS address-space cap bounded allocation in isolated child","limits","Accepted",None,address_limit)
        # Same artifact identity as the successful unmodified ELF check in mutate_build.
        binary=Snapshot().read(fixture.with_name("L-external"))
        need(sha(binary)==subject["inputArtifactHash"],"SnapshotChanged","admitted harness subject")
        add("invalid native harness budget","harness","Unknown","HarnessBudget",lambda:run(binary,timeout=0))
        add("native output exceeds cap","harness","Unknown","ResourceLimit",lambda:run(binary,mode="packets",max_output=8),
            admittedArtifactHash=sha(binary),maxOutputBytes=8)
        add("native wall time expires","harness","Unknown","ResourceLimit",lambda:run(binary,mode="packets",timeout=0.000001),
            admittedArtifactHash=sha(binary),wallLimitSeconds=0.000001)
    return finish(rows,fixture=fixture.relative_to(ROOT).as_posix(),revision=subject["revision"],inputArtifactHash=subject["inputArtifactHash"],
                  platform=platform.platform(),damagedImagesExecuted=0,baseline=baseline,
                  criteriaVersion=first["criteriaVersion"],validatorVersion=first["validatorVersion"])


if __name__=="__main__":
    result=robustness()
    evidence.publish(BASE/"results/robustness.json",result)
    print(result["status"],result["passed"],"/",result["total"])
    for row in result["rows"]:
        if not row["passed"]:
            print(row)
    raise SystemExit(0 if result["status"]=="Accepted" else 1)
