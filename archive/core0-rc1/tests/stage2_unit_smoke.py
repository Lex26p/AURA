"""Submit one real compiler unit exceeding W8.9's frontend limit to a compiler ELF."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.stage2 import profile
from native.stage2.identity import compiler_release
from w5.publish import atomic, locations
from w5.support import bounded, check, parse, sha, wire


def select(out):
    projects,root,_=profile.load()
    rows=profile.tasks(projects,root)
    _,number,minrow=min((len(row[3]),i,row) for i,row in enumerate(rows) if len(row[3])>16384)
    group,pid,owner,raw,exports,imports=minrow
    out.mkdir(parents=True,exist_ok=True)
    receipt={"unit":number,"component":group,"project":pid,"owner":owner,"source":sha(raw),
             "sourceBytes":len(raw),"exports":exports,"imports":imports,"sourceRevision":root["revisionID"]}
    atomic(out/"input.cj1",raw)
    atomic(out/"selection.json",wire(receipt))
    return receipt


def execute(out,compiler,reference,evidence,original=None):
    selection=parse(bounded(out/"selection.json"))
    check(sha(bounded(out/"input.cj1"))==selection["source"] and selection["sourceBytes"]>16384,
          "BuildIdentity","large compiler unit")
    prior=parse(bounded(reference/"objects"/f'{selection["unit"]:03d}'/"receipt.json"))
    check(prior["source"]==selection["source"],"BuildIdentity","reference unit source")
    producer=compiler_release(compiler)
    output=out/"hosted"
    start=monotonic()
    result=subprocess.run([str(compiler),"build",str(out/"input.cj1"),"--output",str(output),"--clean"],
                          capture_output=True,timeout=3600)
    elapsed=round(monotonic()-start,3)
    atomic(out/"stdout.json",result.stdout)
    atomic(out/"stderr.txt",result.stderr)
    check(result.returncode==0,"CompilationFailed",result.stdout.decode(errors="replace")[-1500:])
    observed=json.loads(result.stdout)
    folder,sidecar=locations(output)
    manifest=parse(bounded(sidecar))
    check(observed["status"]=="Accepted" and observed["mode"]==f'stage{producer["generation"]}' and
          observed["compiler"]==producer and observed["buildID"]==manifest["buildID"] and
          sha(bounded(output))==manifest["artifactHash"],"BuildIdentity","accepted compiler release")
    check(manifest["components"]=={observed["mode"]:producer} and
          all(v=="Accepted" for v in manifest["validation"].values()),"BuildIdentity","W5 validation")
    unit,=[k for k,v in manifest["units"].items() if v==[selection["project"],selection["owner"]]]
    name=unit+".o"
    check(sha(bounded(folder/name))==manifest["objects"][name]==prior["object"],"ArtifactHashMismatch","checked ET_REL")
    audit=observed["adapterAudit"]
    check(audit["nativeLibraryLoads"]==audit["pythonProducerCalls"]==0,"ForbiddenProducer","native unit processing")
    row={"status":"Accepted","selection":selection,"producer":producer,"stageResults":observed["stages"],
         "wallSeconds":elapsed,"objectHash":prior["object"],"W5Validation":manifest["validation"],
         "hostedELF":manifest["artifactHash"],"adapterAudit":audit}
    if original:
        old_output=out/"small-profile-output"
        rejected=subprocess.run([str(original),"build",str(out/"input.cj1"),"--output",str(old_output)],
                                capture_output=True,timeout=200)
        old=json.loads(rejected.stdout)
        diagnostic,=old["diagnostics"]
        check(rejected.returncode!=0 and not old_output.exists() and
              old["compiler"]["artifactHash"]==sha(bounded(original)) and
              old["compiler"]["compilerVersion"]=="Stage1/W8.9" and old["status"]=="Unknown" and
              diagnostic["code"]=="ResourceLimit" and diagnostic["actual"]==selection["sourceBytes"] and
              diagnostic["expected"]==16384,"InvalidEvidence","smaller frontend capacity observation")
        row["originalCompiler"]={"artifactHash":old["compiler"]["artifactHash"],"status":old["status"],
                                 "diagnostic":diagnostic}
    atomic(evidence,wire(row))
    print(json.dumps(row,ensure_ascii=False),flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--prepare",action="store_true")
    p.add_argument("--compiler",type=Path)
    p.add_argument("--reference",type=Path)
    p.add_argument("--evidence",type=Path)
    p.add_argument("--original",type=Path)
    a=p.parse_args()
    if a.prepare:
        print(select(a.work.resolve()))
    else:
        if not (a.compiler and a.reference and a.evidence):
            p.error("the compiler, reference build and evidence path are required for execution")
        execute(a.work.resolve(),a.compiler.resolve(),a.reference.resolve(),a.evidence.resolve(),
                a.original.resolve() if a.original else None)
