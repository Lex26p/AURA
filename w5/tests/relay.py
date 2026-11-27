"""Acceptance of the sealed W4 relay and its explicitly separate W5 hosted child."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import tempfile

from w1.frontend import load
from w1.testdata import reseal_snapshot
from w1.wire import cj1
from w2.tests import programs as c
from w3.tests.observations import oir_run
from w4.codegen import emit, validate_artifact
from w5.driver import build, stages
from w5.elf import inspect_object
from w5.support import AS_ARGS, HERE, ROOT, Fault, bounded, sha, tool
from w5.verification import verify_build

ORIGINAL = ROOT/"w2/examples/relay.cj1"
HOSTED = HERE/"examples/relay-hosted.cj1"
EXPECTED = {
    "revision":"sha256:fda2e7be98e9307f195f5f66ee2d6637fc87c950021398e4136dae79471d3dea",
    "root":"sha256:c4efc832f5044b52fad485095b5958630f765e12c775451eeb46b818eb93533f",
    "sirHash":"sha256:a2eb7a65e38b4087ca461184be0b6b6effcdb19c05bb092689fd33403f03f262",
    "oirHash":"sha256:040ddd40304ebe2201225ae2aed7bc64001a26238ce49913eb9a6f6a4460e289",
    "mirHash":"sha256:281ab943e98d1e74636b38d170521de9b461cd9dcc7eec3967b6eb536c98cd5a",
    "objectTextSHA256":"cf14ec6ec807888fa0b6e5c13c2c52374958d58818eadcf789e6aa4aee8f7af6",
}


def equal(actual,wanted,rule):
    if actual!=wanted:
        raise AssertionError(f"{rule}: expected {wanted!r}, observed {actual!r}")


def child(parent):
    project=deepcopy(parent["project"])
    project["entry"]={"module":"app","def":"main"}
    modules=deepcopy(parent["modules"])
    app=next(m for m in modules if m["id"]=="app")
    ops=[c.n("local","stack.place","U8"),
         c.n("init","ref.store",c.v("local"),{"u8":5}),
         c.n("loan","borrow.write",c.v("local")),
         c.call("returned","run",c.v("loan"),regions=[("output","scratch")]),
         c.n("endLoan","borrow.end",c.v("loan")),
         c.n("stored","ref.load",c.v("local")),
         c.n("agrees","u8.eq",c.v("returned"),c.v("stored"))]
    blocks=[c.block("entry",ops,c.n("check","condbr",c.v("agrees"),c.edge("consistent"),c.edge("mismatch"))),
            c.block("consistent",[],c.ret(c.v("stored"),"observation")),
            c.block("mismatch",[],c.ret({"u8":251},"inconsistent"))]
    app["definitions"].append(c.fn("main",[],"U8",blocks,regions=["scratch"]))
    change="w5-hosted-relay"
    package=cj1.package(project,modules,change=change,parents=[parent["revisionID"]])
    for ident in package["snapshot"]["identities"]:
        if ident.get("def")=="main" and ident["module"]=="app":
            ident["birth"]=change
    return reseal_snapshot(package)


def preserved(parent,derived):
    equal(derived["revision"]["parents"],[parent["revisionID"]],"direct revision lineage")
    equal(derived["project"],dict(parent["project"],entry={"module":"app","def":"main"}),"project inputs")
    old={m["id"]:m for m in parent["modules"]}
    checked=[]
    for module in derived["modules"]:
        normalized=deepcopy(module)
        if normalized["id"]=="app":
            normalized["definitions"]=[d for d in normalized["definitions"] if d["id"]!="main"]
        equal(normalized,old[normalized["id"]],"old bodies, declarations, exports and imports")
        checked.extend(normalized["id"]+"."+d["id"] for d in normalized["definitions"])
    return sorted(checked)


def pinned(folder):
    folder.mkdir(parents=True,exist_ok=True)
    front=load(ORIGINAL,revision=EXPECTED["revision"])
    sir,oir,mir=stages(front)
    asm=emit(mir)
    baseline=("module.sir",sir.export_result(),"w2/examples/relay.sir"),("module.oir",oir.export_result(),"w3/examples/relay.oir"),("module.mir",mir.export_result(),"w4/examples/relay.mir"),("module.s",asm.encode(),"w4/examples/relay.s")
    for name,content,reference in baseline:
        equal(content,bounded(ROOT/reference),"byte identity "+reference)
        (folder/name).write_bytes(content)
    tool(["as",*AS_ARGS,"-o","module.o","module.s"],folder)
    raw=bounded(folder/"module.o")
    info=inspect_object(raw)
    evidence=validate_artifact(raw,mir)
    equal(evidence["status"],"Accepted","independent W4 instruction decoders")
    hashes={"revision":front.revision,"root":front.root,"sirHash":sir.sir_hash,"oirHash":oir.oir_hash,
            "mirHash":mir.mir_hash,"objectTextSHA256":info["textHash"]}
    equal(hashes,EXPECTED,"six W5 baseline identifiers")
    equal(evidence["textHash"],info["textHash"],"W4 decoder and W5 ELF inspection")
    equal(evidence["objectHash"],sha(raw)[7:],"ET_REL integrity")
    (folder/"disassembly.txt").write_bytes(tool(["objdump","-drw","-M","intel","module.o"],folder))
    with tempfile.TemporaryDirectory(prefix="w5-original-relay-") as temp:
        try:
            build(ORIGINAL,Path(temp)/"program",revision=front.revision)
        except Fault as exc:
            equal((exc.status,exc.code),("Rejected","HostedEntrySignature"),"original hosted refusal")
            excluded=exc.report()
        else:
            raise AssertionError("unowned writable entry parameter was admitted")
        equal((Path(temp)/"program").exists(),False,"original hosted ELF not published")
    return {"stage":"ET_REL","expected":EXPECTED,"measured":hashes,"objectSHA256":sha(raw),
            "w4Validation":evidence,"directHostedBuild":excluded,"source":"w2/examples/relay.cj1",
            "semantics":"accepted original app.run requires a caller-supplied writable U8 reference"}


def run(out,report):
    original=json.loads(bounded(ORIGINAL))
    hosted=json.loads(bounded(HOSTED))
    equal(bounded(HOSTED),cj1.encode(child(original)),"canonical published derivative")
    intact=preserved(original,hosted)
    parent=pinned(out/"relay-pinned")
    exe=out/"relay-hosted"/"app"
    manifest=build(HOSTED,exe,revision=hosted["revisionID"],keep_intermediates=True)
    independently=verify_build(exe.with_name("app.manifest.json"),expected_build_id=manifest["buildID"],
                               expected_revision=hosted["revisionID"])
    equal(independently["status"],"Accepted","hosted build provenance")
    oir=json.loads(bounded(exe.with_name("app.build")/"module.oir"))
    oracle=oir_run(oir,"main",[])
    equal(oracle["termination"],{"return":17},"OIR observation")
    equal([x[0] for x in oracle["events"]],["write","borrow.write","read","write","read","borrow.end","read"],
          "loan lifecycle and relay trace")
    p=subprocess.run([str(exe.resolve())],cwd=exe.parent,env={},stdin=subprocess.DEVNULL,
                     capture_output=True,timeout=15)
    equal((p.returncode,p.stdout,p.stderr),(17,b"",b""),"standalone kernel process")
    result={"status":"Accepted","original":parent,"hostedChild":{"source":"w5/examples/relay-hosted.cj1",
            "parent":EXPECTED["revision"],"unchangedDefinitions":intact,"addedDefinition":"app.main",
            "entryContract":"() -> U8; scratch binds to local stack storage","buildID":manifest["buildID"],
            "artifactHash":manifest["artifactHash"],"revision":manifest["revision"],"root":manifest["root"],
            "sirHash":manifest["sirHash"],"oirHash":manifest["oirHash"],"mirHash":manifest["mirHash"],
            "verifiedBuild":independently["status"],"oirObservation":oracle,
            "nativeProcess":{"exit":p.returncode,"stdin":"/dev/null","stdoutHex":p.stdout.hex(),"stderrHex":p.stderr.hex(),"environment":{}},
            "evidenceDirectory":"relay-hosted/app.build"}}
    report.write_text(json.dumps(result,indent=2,ensure_ascii=False)+"\n",encoding="utf8")
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish-fixture",action="store_true")
    parser.add_argument("--out",type=Path,default=HERE/"artifacts")
    parser.add_argument("--report",type=Path,default=HERE/"tests/relay-results.json")
    args=parser.parse_args()
    if args.publish_fixture:
        HOSTED.write_bytes(cj1.encode(child(json.loads(bounded(ORIGINAL)))))
    else:
        result=run(args.out,args.report)
        print(json.dumps({"status":result["status"],"original":result["original"]["measured"],
                          "hostedExit":result["hostedChild"]["nativeProcess"]["exit"]}))

