"""Create or verify the W6 delivery inventory. Pin the printed seal outside the release."""
import argparse
import json
from pathlib import Path
import platform
import sys
from .common import BASE,ROOT,Issue,Snapshot,need,parse,sha,wire
from .evidence import fetch,publish
from .provenance import trust,versions

MANIFEST=BASE/"manifest.json"


def documents():
    return [ROOT/"W6_ACCEPTANCE.md",*(p for p in BASE.rglob("*") if p.is_file()
            and p!=MANIFEST and "__pycache__" not in p.parts and p.suffix!=".pyc"
            and "/results/evidence/index/" not in p.as_posix())]


def qualify():
    campaign=parse((BASE/"results/campaign.json").read_bytes())
    generated=parse((BASE/"results/generated.json").read_bytes())
    sources={k:parse((BASE/"results"/(k+".json")).read_bytes()) for k in
             ("ir-faults","machine","compiler-fault","numeric","robustness","repro","provenance-faults","baseline-relay","endpoints",
              "manifest-bytes","no-llvm")}
    for k,v in {**sources,"campaign":campaign,"generated":generated}.items():
        need(v.get("status")=="Accepted","UnqualifiedCampaign",k)
    ident=versions()
    need(campaign["version"]==ident,"StaleQualification","campaign")
    baseline=trust()
    need(campaign["baseline"]==baseline,"StaleQualification","upstream")
    for r in [*campaign["w5"].values(),*campaign["generated"]]:
        rep=fetch(BASE/"results/evidence",r["validationID"])
        need(rep["provenance"]==ident and rep["status"]=="Accepted","StaleQualification",r["validationID"])
    for r in generated["rows"].values():
        rep=fetch(BASE/"results/evidence",r["validationID"])
        need(rep["provenance"]==ident and rep["status"]=="Accepted","StaleQualification",r["validationID"])
    need(sources["robustness"]["validatorVersion"]==ident["validatorVersion"]
         and sources["compiler-fault"]["versions"]==ident,"StaleQualification","fault qualification")
    return {"target":campaign["version"]["target"],"baseline":baseline,"environment":platform.platform(),
            "distro":platform.freedesktop_os_release().get("PRETTY_NAME"),"currentVersions":ident,
            "toolsAtBuild":parse((ROOT/"w5/artifacts/programs/A-hello/A-hello.manifest.json").read_bytes())["tools"],
            "campaigns":{name:sha((BASE/"results"/(name+".json")).read_bytes())
                         for name in (*sources,"generated","campaign")}}


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("action",choices=("seal","verify"))
    ap.add_argument("--expected-sha256")
    args=ap.parse_args()
    if args.action=="seal":
        data=qualify()
        files={p.relative_to(ROOT).as_posix():sha(p.read_bytes()) for p in sorted(documents())}
        publish(MANIFEST,{"format":"AURA.W6.Delivery/1","status":"Accepted","files":files,**data})
    snap=Snapshot(budget=1<<34)
    raw=snap.read(MANIFEST)
    seal=sha(raw)
    if args.expected_sha256:
        need(args.expected_sha256.removeprefix("sha256:")==seal[7:],"ReleaseSeal","manifest")
    m=parse(raw)
    need(m["format"]=="AURA.W6.Delivery/1","InvalidManifest","format")
    for name,want in m["files"].items():
        p=Path(name)
        need(not p.is_absolute() and ".." not in p.parts and (p.parts[0]=="w6" or name=="W6_ACCEPTANCE.md"),"ReleasePath",name)
        need(sha(snap.read(ROOT/p))==want,"ReleaseContent",name)
    snap.confirm()
    print(json.dumps({"status":"Accepted","manifestHash":seal,"files":len(m["files"])}))


if __name__=="__main__":
    main()

