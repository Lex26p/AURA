"""Qualify the G01 source/ET_REL/ELF correspondence on the real physical-memory manager."""
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from allocation_package import canonical, digest, write_archive
from r16_suite import EVIDENCE, ROOT, cli as driver, control, load, sha
from r17_suite import Session

sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import bootstrap
import ai_cli
from ai_common import Fault
import ai_incremental
from consistency_machine import read_machine
from consistency_native import FILES, verify
from frontend import Diagnostic
from r16_native import actual_faults


def mutation_checks(folder,image,work):
    plan=load(folder/"semantic-plan.json")
    sir=load(folder/"sir.json")
    for name in (*FILES,"structured.s","structured.o"):
        shutil.copyfile(folder/name,work/name)
    assert verify(work,plan,sir,image)["functions"]==len(plan["functions"])
    refusals={}

    def expect(label,code,change):
        filename=change()
        try:
            verify(work,plan,sir,image)
        except Diagnostic as exc:
            assert exc.code==code,(label,exc.code,exc.detail)
            refusals[label]=cli.diagnostic_record(exc)
        else:
            raise AssertionError(("accepted native mismatch",label))
        finally:
            shutil.copyfile(folder/filename,work/filename)

    def mutate_object():
        obj,_,_=read_machine(folder)
        offset=obj.sections[".text"].offset
        data=bytearray((work/"structured.o").read_bytes())
        data[offset]^=1
        (work/"structured.o").write_bytes(data)
        return "structured.o"

    def alter_claim(key):
        claim=load(work/"native-machine.json")
        row=next(iter(claim["functions"].values()))
        row[key]=row[key]+1 if key=="address" else ".text.start"
        (work/"native-machine.json").write_bytes(canonical(claim))
        return "native-machine.json"

    def move_occurrence():
        mapping=load(work/"lowering-map.json")
        # Rebind an actual call's emitted lines to a different existing operation.
        for fn in mapping["functions"].values():
            owners={line[2] for line in fn["lines"] if line[2]}
            if fn["calls"] and len(owners)>1:
                call=next(iter(fn["calls"]))
                other=next(uid for uid in sorted(owners) if uid!=call)
                for line in fn["lines"]:
                    if line[2]==call:
                        line[2]=other
                break
        else:
            raise AssertionError("no call site in the PMM")
        (work/"lowering-map.json").write_bytes(canonical(mapping))
        return "lowering-map.json"

    expect("object byte","StageObjectMismatch",mutate_object)
    expect("section","StageObjectMismatch",lambda:alter_claim("section"))
    expect("address","StageObjectMismatch",lambda:alter_claim("address"))
    expect("occurrence and machine span","StageRelocationMismatch",move_occurrence)
    # Independent assembly/link of replacements exercises real relocation and ABI targets.
    substitutions=actual_faults(folder,image,plan,sir,work)
    return {"claimsAndObject":refusals,"assembledSubstitutions":substitutions}


def rejected_candidate(session,changes,other_object):
    original=ai_incremental.run_json
    count=0

    def inject(args,code,request=None):
        nonlocal count
        result=original(args,code,request)
        if request is not None and "previous" in request and "output" in request:
            private=Path(request["output"]).resolve(strict=True).parent/"ir/structured.o"
            assert other_object.read_bytes()!=private.read_bytes()
            # Only replace the object of the private candidate, after production
            # and before the normal independent verifier in another process.
            private.write_bytes(other_object.read_bytes())
            count+=1
        return result

    before=session.rev
    with patch.object(ai_incremental,"run_json",inject):
        try:
            ai_cli.dispatch(session.store,{"baseRevision":before,"changes":changes},"patch")
        except Fault as exc:
            assert exc.code=="VerificationFailed" and exc.detail["diagnostics"][0]["code"]=="ObjectIdentity",exc
            diagnostic=exc.detail["diagnostics"][0]
        else:
            raise AssertionError("published a candidate with the wrong object")
    assert count==1 and (session.store/"current").resolve().name==before[7:]
    return diagnostic


def main():
    archive=EVIDENCE/"r19-g01-baseline.zip"
    source=ROOT/"examples/physical-memory/project.cj1"
    reference=load(EVIDENCE/"r11-build-manifest.json")
    with TemporaryDirectory(prefix="aura-r19-listing-") as tmp,ZipFile(archive) as old:
        work=Path(tmp)
        entry=work/"source/project.cj1"
        entry.parent.mkdir()
        for item in old.namelist():
            if item.startswith("source/"):
                (work/item).write_bytes(old.read(item))
        capture=json.loads(old.read("observations.json"))
        cold=work/"full"
        clean=driver("build",entry,"--output",cold)
        image=cold.resolve()
        bundle=image.parent/"ir"
        confirmed=driver("verify",cold,"--source",entry,"--build-id",clean["buildID"])
        # The correction changes validation, not the emitted program or object.
        assert old.read("rejected/structured-program")==image.read_bytes()
        assert old.read("rejected/structured.o")==(bundle/"structured.o").read_bytes()
        expected=control("physical",cold,work,reference)
        assert expected==capture["control"]["observation"]
        session=Session(work,source)
        initial=session.call("Init",source=str(source))
        old_rev=session.rev
        changes=[{"op":"capabilities","target":initial["project"],
                  "value":{k:load(entry)["project"][k] for k in ("requires","catalogs")}}]
        preview=session.call("Validate",changes=changes)
        assert not preview["published"] and session.rev==old_rev
        rejection=rejected_candidate(session,changes,session.directory/"program.build"/"structured.o")
        assert sha(session.directory/"program")==capture["control"]["elf"]==initial["artifactHash"]
        assert control("physical",session.directory/"program",work,reference)==expected
        session.call("Verify")
        result=session.call("Patch",changes=changes,compareFull=True)
        assert session.rev!=old_rev and result["incremental"]["reference"]["identical"]
        assert result["artifactHash"]==confirmed["artifactHash"]==sha(session.directory/"program")
        assert control("physical",session.directory/"program",work,reference)==expected
        final=session.call("Verify")
        previous=session.store/"revisions"/old_rev[7:]/"program"
        assert sha(previous)==initial["artifactHash"]
        damage=work/"mutations"
        damage.mkdir()
        negatives=mutation_checks(bundle,image,damage)
        files={"physical/program":image.read_bytes(),"physical/program.manifest.json":Path(str(cold)+".manifest.json").read_bytes()}
        files.update({"physical/program.build/"+p.name:p.read_bytes() for p in bundle.iterdir()})
        files.update({"physical/source/"+p.name:p.read_bytes() for p in entry.parent.iterdir()})
        products=EVIDENCE/"r19-g01-products.zip"
        write_archive(products,files)
        evidence={"format":"AURA.R19.CompilerConsistency/1","status":"Accepted","client":"physical-memory",
                  "historical":sha(archive),"capture":capture,"products":sha(products),"test":sha(Path(__file__)),
                  "source":sha(entry),"profile":load(entry)["project"]["requires"],"object":sha(bundle/"structured.o"),
                  "elf":sha(image),"full":confirmed,"structural":final,"comparison":result["incremental"]["reference"],
                  "expected":reference["archivedRun"],"actual":expected,"formerRevision":old_rev,"revision":session.rev,
                  "rejectedCandidate":rejection,"formerELF":sha(previous),"negative":negatives}
        (EVIDENCE/"r19-g01.json").write_bytes(canonical(evidence)+b"\n")
        print("Accepted G01. Historical line",capture["candidate"]["line"],"ELF",sha(image),flush=True)


if __name__=="__main__":
    main()
