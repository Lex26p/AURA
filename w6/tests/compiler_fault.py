"""Inject a benign one-literal error into a test-local compiler handoff, leaving W0–W5 intact."""
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from w6.common import BASE,ROOT,need,parse,sha,wire
from w6.evidence import publish
from w6.pipeline import validate
from w6.oracle import observe,observe_sir
from w6.provenance import trust,versions


def main():
    from w5 import driver
    from w5.tests.snapshot import run as head_during_build
    source=ROOT/"w5/examples/A-hello.cj1"
    out=BASE/"artifacts/fault/return-one/program"
    original=driver.compile_result
    def faulty(front):
        data=front.model()
        term=data["packages"][0]["modules"][0]["definitions"][0]["body"]["blocks"][0]["terminator"]
        need(term["op"]=="return" and term["args"]==[{"u8":0}],"Fixture","return literal")
        term["args"][0]["u8"]=1
        return original(replace(front,_bytes=wire(data)))
    with patch.object(driver,"compile_result",faulty):
        m=driver.build(source,out,keep_intermediates=True)
    baseline=trust()
    r=validate(out,source=source,store=BASE/"results/evidence",baseline=baseline,fresh=True)
    need(r["status"]=="Rejected" and r["diagnostics"][0]["stage"]=="sir","FaultEscaped",r["diagnostics"])
    pkg=parse(source.read_bytes())
    folder=out.with_name("program.build")
    sir=parse((folder/"module.sir").read_bytes());mir=parse((folder/"module.mir").read_bytes())
    s=observe(pkg)
    o=observe_sir(sir,("app","run"))
    need([s["exitCode"],o["exitCode"]]==[0,1],"FaultFixture",[s,o])
    instructions=[{"id":i["id"],"mnemonic":i["mnemonic"],"operands":i["operands"]}
                  for f in mir["functions"] for b in f["blocks"] for i in b["instructions"] if i["origin"].get("sourceNode")=="done"]
    snapshot=head_during_build()
    result={"status":"Accepted","kind":"intentional compiler fault injection","program":m["project"],"revision":m["revision"],
            "buildID":m["buildID"],"artifactHash":m["artifactHash"],"compilerResult":"Accepted","producerClaims":m["validation"],
            "validationID":r["validationID"],"validatorResult":r["status"],"diagnostic":r["diagnostics"][0],
            "expectedExit":s["exitCode"],"observedSIRExit":o["exitCode"],"nativeRun":"withheld after rejection",
            "source":source.relative_to(ROOT).as_posix(),"sourceOp":"return","sourceNode":"done","input":[],
            "counterexample":"hosted entry, one block, zero ordinary operations, one return of a literal; the one-literal replacement is sufficient",
            "machineInstructions":instructions,"sourceHash":sha(source.read_bytes()),"versions":versions(),"headDuringBuild":snapshot}
    publish(BASE/"results/compiler-fault.json",result)
    print(r["status"],r["diagnostics"],snapshot["status"])


if __name__=="__main__":
    main()

