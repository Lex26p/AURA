"""Two real CLI invocations, one inconsequential byte change in the retained manifest."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from w6 import evidence
from w6.common import BASE, ROOT, need, parse, sha


def run():
    fixture=ROOT/"w5/artifacts/programs/A-hello/A-hello.manifest.json"
    original=fixture.read_bytes()
    modified=original+b" "
    need(parse(original)==parse(modified),"WhitespaceFixture","JSON structures must coincide")
    with tempfile.TemporaryDirectory(prefix="aura-w6-manifest-bytes-") as temporary:
        directory=Path(temporary)
        manifest=directory/"selected.manifest.json"
        inputs=directory/"selected.build"
        inputs.mkdir()
        shutil.copyfile(fixture.parent/"A-hello.build/sources.json", inputs/"sources.json")
        store=directory/"evidence"
        args=[sys.executable,"-B","-m","w6.cli","validate",str(manifest),"--source",str(ROOT/"w5/examples/A-hello.cj1"),
              "--stage","frontend","--store",str(store)]
        results=[]
        for raw in (original, modified):
            manifest.write_bytes(raw)
            command=subprocess.run(args,cwd=ROOT,capture_output=True,timeout=240)
            report=json.loads(command.stdout)
            results.append({"exitCode":command.returncode,"stderr":command.stderr.decode(),"output":report})
            need(command.returncode==0 and report["status"]=="Accepted" and report["manifestHash"]==sha(raw),
                 "WhitespaceValidation",{"exit":command.returncode,"report":report})
        first,second=(case["output"] for case in results)
        for key in ("selectedSourceHash","revision","buildID","root","scope","provenance","checked"):
            need(first[key]==second[key],"ChangedControl",key)
        for key in ("manifestHash","inputKey","validationID"):
            need(first[key]!=second[key],"CacheKeyCollision",key)
        for result in (first,second):
            need(evidence.reuse(store,result["inputKey"])==result,"CacheAlias",result["validationID"])
        return {"format":"AURA.W6.ManifestByteIdentity/1","status":"Accepted","statusCode":0,
                "subject":fixture.relative_to(ROOT).as_posix(),"stage":"frontend",
                "change":{"offset":len(original),"appendedHex":"20","sameParsedValue":True},
                "publishedReports":len(list((store/"reports").glob("*.json"))),"results":results}


if __name__=="__main__":
    result=run()
    evidence.publish(BASE/"results/manifest-bytes.json",result)
    print(result["status"],"report count",result["publishedReports"])
