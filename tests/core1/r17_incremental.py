"""Warm admission, object reuse, clean-build comparison and publication failures on the released PMM."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import bootstrap
import ai_incremental as ai
from ai_common import Fault
from consistency_gate import publish_verified
from core1_profile import read_project_with_size
from publication import canonical,file_hash
from structured_build import resolve


def read(source):
    raw,_,size=read_project_with_size(source)
    return resolve(raw,source.parent,size)[0]


def execute(program):
    old=json.loads((ROOT/"evidence/core1/r11-build-manifest.json").read_bytes())["archivedRun"]
    words=old["inputWords"]
    proc=subprocess.run([program],input=struct.pack(f"<{len(words)}Q",*words),capture_output=True,timeout=30)
    assert proc.returncode==old["exit"] and not proc.stderr
    expected=[v for reply in old["replies"] for v in reply]
    assert [v[0] for v in struct.iter_unpack("<Q",proc.stdout)]==expected
    return len(expected)


def main():
    evidence=ROOT/"evidence/core1"
    old=json.loads((evidence/"r16-build-manifest.json").read_bytes())
    archive=evidence/"r16-products.zip"
    assert file_hash(archive)==old["archive"]
    cases={}
    with TemporaryDirectory(prefix="aura-r17-incremental-test-") as tmp:
        work=Path(tmp)
        with ZipFile(archive) as z:
            for member in z.namelist():
                if member.startswith(("physical/","examples/physical-memory/")):
                    z.extract(member,work)
        baseline=work/"physical/program"
        source=work/"examples/physical-memory/project.cj1"
        base_manifest=json.loads((baseline.parent/"program.manifest.json").read_bytes())
        parts={p.name:p for p in (baseline.parent/"program.build").iterdir()}
        out=work/"active"
        publish_verified(out,baseline,base_manifest,parts,source,cli.DEFAULT,None)
        old_plan,cache,cold=ai.analyze(read(source))
        original_hash=file_hash(out)
        module=source.parent/"allocator.cj1"
        original=json.loads(module.read_bytes())
        function=next(f for f in original["functions"] if f["id"]=="isPower")
        cond=function["body"][0][1]
        assert cond[0]=="=="
        cond[1],cond[2]=cond[2],cond[1]  # symmetric comparison, different instruction order
        module.write_bytes(canonical(original))
        plan,current,warm=ai.analyze(read(source),cache=cache,expected_cache=cache["seal"])
        assert warm["analyzed"]==["isPower"] and len(warm["reused"])==len(cold["analyzed"])-1,warm
        args={"plan":plan,"cache":current,"expected_cache":current["seal"],"previous":baseline,
              "previous_id":base_manifest["buildID"]}
        good=ai.build(source,out,compare=True,**args)
        report=good["incremental"]
        assert report["reference"]["identical"] and report["reference"]["elf"]==file_hash(out)!=original_hash
        assert report["objects"]=={"rebuilt":["structured.o"],"reused":["structured-runtime.o"]},report
        observations=execute(out)
        fixed=out.resolve()
        def refuse(n,code,reason,action):
            try:
                action()
            except Fault as exc:
                assert exc.code==code and exc.context.get("reason")==reason,(exc.code,exc.detail,exc.context)
                assert out.resolve()==fixed and file_hash(out)==good["artifactHash"]
                cases[n]={"code":code,"reason":reason,"oldRevisionIntact":True}
                if n==21:
                    assert exc.detail["code"]=="ObjectIdentity",exc.detail
                    cases[n]["compilerCode"]=exc.detail["code"]
                if n==22:
                    assert (exc.context["expected"],exc.context["actual"])==(original_hash,good["artifactHash"])
                    cases[n].update(expected=original_hash,actual=good["artifactHash"])
            else:
                raise AssertionError(f"case {n} reached publication")
        refuse(17,"ValidationFailed","StaleSemanticPlan",lambda:ai.build(source,out,**{**args,"plan":old_plan}))
        refuse(18,"ValidationFailed","StaleCache",lambda:ai.analyze(read(source),cache=cache,expected_cache=current["seal"]))
        cache_object=parts["structured-runtime.o"]
        cache_object.write_bytes(cache_object.read_bytes()+b"changed")
        refuse(21,"BuildFailed","CompilerRejected",lambda:ai.build(source,out,**args))
        real=ai.run_json
        def divergent(command,*rest):
            if command[0]=="sh" and command[2]=="build":
                # Substitute a genuine, separately compiled historical revision
                # on the reference side. Each ELF has a valid original R16 receipt.
                command=[*command[:3],ROOT/"examples/physical-memory/project.cj1",*command[4:]]
            return real(command,*rest)
        with patch.object(ai,"run_json",divergent):
            refuse(22,"VerificationFailed","IncrementalMismatch",
                   lambda:ai.build(source,out,compare=True,**{**args,"previous":None,"previous_id":None}))
        result={"format":"AURA.AI.IncrementalQualification/1","status":"Accepted","source":"physical-memory",
                "sourcePin":current["source"],"plan":current["plan"],"buildID":good["buildID"],"elf":good["artifactHash"],
                "tests":cases,"incremental":report,"admission":warm,"historicalReplyWords":observations,
                "test":file_hash(Path(__file__))}
        (evidence/"r17-incremental.json").write_bytes(canonical(result)+b"\n")
        print("Accepted PMM incremental admission, reused platform object, full comparison and four rejections")


if __name__=="__main__":
    main()
