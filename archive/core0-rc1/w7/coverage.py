"""Qualification matrix keyed by W0 OpID and exact node sites in published Core0 witnesses."""
import argparse
from collections import Counter
from pathlib import Path
import tempfile
from unittest.mock import patch

from w1.frontend import load
from w1.wire import Failure, cj1
from w2.semantic import compile_result
from w2.tests import programs as c
from w6.common import need, parse, sha, wire
from w6.evidence import ident, publish
from w7.oracle import World, observe_layers

HERE = Path(__file__).resolve().parent
ART = HERE/"artifacts"


def file_sha(path):
    return sha(path.read_bytes())


def ir_sites(ir):
    out = {}
    for f in ir["functions"]:
        for b in f["blocks"]:
            for n in [*b["operations"], b["terminator"]]:
                if "opcode" in n:
                    op, node = n["opcode"],n["origin"]["node"]
                else:
                    op, node = n["op"],n["id"]
                out[(*f["id"],b["id"],node)]=op
    return out


def canonical_sites(packages):
    out = {}
    for pkg in packages:
        for m in pkg["modules"]:
            for f in m["definitions"]:
                for b in f.get("body",{}).get("blocks",[]):
                    for n in [*b["operations"], b["terminator"]]:
                        key = (pkg["project"]["id"],m["id"],f["id"],b["id"],n["id"])
                        need(key not in out,"DuplicateSite",key)
                        need(n["version"]==1,"OpVersion",n["version"])
                        out[key] = n["op"]
    return out


def receipt_body(report):
    return {k:v for k,v in report.items() if k!="validationID"}


def summarize(report_path,exe,*,w6_numeric=False,pinned=None):
    r=parse(report_path.read_bytes())
    need(r["status"]=="Accepted","CoverageAdmission",str(exe))
    if w6_numeric:
        need(ident(receipt_body(r))==r["validationID"],"CoverageValidationID",str(report_path))
        need(r["stages"]["execution"]["status"]=="Accepted","CoverageNative",str(report_path))
        native=r["stages"]["execution"]["evidence"]["native"]
    else:
        need(sha(b"aura:w7:validation:1\0"+wire(receipt_body(r)))==r["validationID"],"CoverageValidationID",str(report_path))
        if pinned is not None:
            need(r["components"]==pinned,"CoverageStaleValidator",str(report_path))
        need(r["stages"]["execution"]=="Accepted","CoverageNative",str(report_path))
        native=r["observed"]
    manifest=Path(str(exe)+".manifest.json")
    need(file_sha(manifest)==r["manifestHash"],"CoverageManifest",str(manifest))
    m=parse(manifest.read_bytes())
    need(file_sha(exe)==m["artifactHash"]==r["artifactHash"],"CoverageELF",str(exe))
    folder=Path(str(exe)+".build")
    ir={}
    for filename in ("sources.json","module.sir","module.oir"):
        data=(folder/filename).read_bytes()
        need(sha(data)==m["intermediates"][filename],"CoverageStage",filename)
        ir[filename]=parse(data)
    pkgs=ir["sources.json"]
    sources=canonical_sites(pkgs)
    need(sources==ir_sites(ir["module.sir"])==ir_sites(ir["module.oir"]),"CoverageSites",str(manifest))
    primary=next(p for p in pkgs if p["revisionID"]==r["revision"])
    need(sha(cj1.encode(primary))==r["selectedSourceHash"],"CoverageSelectedSource",r["revision"])
    steps={}
    original=World.step
    def track(world,site,op):
        steps.setdefault(world,[]).append((tuple(site),op))
        return original(world,site,op)
    with patch.object(World,"step",track):
        streams=observe_layers(pkgs,ir["module.sir"],ir["module.oir"],r["revision"])
    a,b,d=steps.values()
    need(a==b==d,"CoverageTraceOrder",str(exe))
    need(all(sources.get(site)==op for site,op in a),"CoverageOccurrence",str(exe))
    hashes=[sha(wire(obs)) for obs in streams]
    need(len(set(hashes))==1,"CoverageSemantics",str(exe))
    if not w6_numeric:
        need(hashes==r["traceHashes"],"CoverageRecordedTrace",str(exe))
    need({k:streams[0][k] for k in native}==native,"CoverageNativeObservation",str(exe))
    counts=Counter(op for _,op in a)
    need(dict(counts)==streams[0]["executedOps"],"CoverageTraceCounts",str(exe))
    example={}
    for site,op in a:
        example.setdefault(op,list(site))
    case=exe.relative_to(ART).as_posix()
    info={"program":exe.relative_to(HERE).as_posix(),"report":report_path.relative_to(HERE).as_posix(),
          "sourceClosure":(folder/"sources.json").relative_to(HERE).as_posix(),
          "revision":r["revision"],"artifactHash":r["artifactHash"],"validationID":r["validationID"],
          "witness":"W6 execution receipt + W7 three-layer replay" if w6_numeric else "W7 execution receipt + three-layer replay",
          "exitCode":native["exitCode"],"stdoutBytes":len(bytes.fromhex(native["stdoutHex"])),
          "stdoutHash":sha(bytes.fromhex(native["stdoutHex"])),"nativePackets":len(native["packetsHex"]),
          "oracleTraceHash":hashes[0],"executedCounts":dict(sorted(counts.items())),
          "presentCounts":dict(sorted(Counter(sources.values()).items()))}
    return case,info,example


def local_inference():
    """Execute real W1/W2 on legal typed CJ1 and three independently resealed invalid inputs."""
    def make(literal=None,parameter="U8"):
        echo=c.linear("echo",[c.param("byte",parameter)],parameter,[c.n("paramCopy","copy",c.p("byte"))],c.ret(c.v("paramCopy")))
        tagged={"u8":7} if literal is None else literal
        main=c.linear("run",[],"U8",[c.n("tagged","copy",tagged),c.call("roundtrip","echo",c.v("tagged")),
                      c.n("checked","u8.add.checked",c.v("roundtrip"),{"u8":0})],c.ret(c.v("tagged")))
        return c.one("w7TypeInference",[echo,main])
    def admit(pkg,tmp):
        path=Path(tmp)/"source.cj1"
        raw=cj1.encode(pkg)
        path.write_bytes(raw)
        front=load(path,revision=pkg["revisionID"])
        return compile_result(front).model()
    with tempfile.TemporaryDirectory(prefix="aura-w7-infer-") as tmp:
        s=admit(make(),tmp)
        types={n["id"]:n["type"] for f in s["functions"] for b in f["blocks"] for n in b["operations"]}
        wanted={"paramCopy":"U8","tagged":"U8","roundtrip":"U8","checked":{"result":"U8.Overflow"}}
        need(types==wanted,"InferenceTypes",types)
        bad={}
        direct=c.one("directContext",[c.linear("run",[],"U8",[],c.ret(7))])
        for name,pkg,code in (("untagged-in-copy",make(7),"Schema"),("untagged-in-U8-return",direct,"Schema"),
                              ("U8-as-U32-call-parameter",make(parameter="U32"),"TypeMismatch")):
            try:
                admit(pkg,tmp)
            except Failure as exc:
                need(exc.item["code"]==code,"InferenceDiagnostic",exc.item)
                bad[name]={"revision":pkg["revisionID"],"diagnostic":exc.item}
            else:
                raise AssertionError(name)
    return {"typedProgram":{"revision":s["revision"],"sirHash":s["sirHash"],"inferredNodeTypes":types},
            "rejected":bad,"wire":"CJ1 literals carry a type tag; node results are inferred from operand definitions, explicit signatures and OpID. The serialized model has no untyped-literal token. Even a known U8 return type does not admit a bare JSON integer."}


def main():
    cli=argparse.ArgumentParser()
    cli.add_argument("--partial",action="store_true",help="inspect current witnesses without publishing acceptance")
    args=cli.parse_args()
    ops={r["opID"] for r in cj1.data("catalog/operations.json")["operations"]}
    need(len(ops)==47,"CoverageCatalog",len(ops))
    paths=[(p,p.with_name(p.name[:-8]),False) for p in sorted(ART.rglob("*.w7.json")) if parse(p.read_bytes())["status"]=="Accepted"]
    numeric=ART/"numeric/witness/program"
    if not any(exe==numeric for _,exe,_ in paths):
        paths.append((HERE/"results/numeric-raw/witness.validation.json",numeric,True))
    from w7.runner import identity
    from w7.freeze import check
    frozen=None if args.partial else check()["freezeID"]
    pinned=None if args.partial else identity()
    holdout_path=HERE/"results/holdout.json"
    if not args.partial:
        holdout=parse(holdout_path.read_bytes())
        need(holdout["status"]=="Accepted" and holdout["freezeID"]==frozen,"CoverageHoldout",holdout["status"])
        need(len({r["name"] for r in holdout["subjects"]})==len(holdout["subjects"])==10,
             "CoverageHoldoutCount",len(holdout["subjects"]))
    programs={}
    coverage={op:{"presentSites":0,"executedSteps":0,"presentPrograms":0,"executedPrograms":0,"example":None} for op in sorted(ops)}
    for report,exe,numeric in paths:
        case,info,example=summarize(report,exe,w6_numeric=numeric,pinned=pinned)
        need(case not in programs,"CoverageDuplicateProgram",case)
        programs[case]=info
        for op,count in info["presentCounts"].items():
            rec=coverage[op]
            rec["presentSites"]+=count
            rec["presentPrograms"]+=1
            count=info["executedCounts"].get(op,0)
            if count:
                rec["executedSteps"]+=count
                rec["executedPrograms"]+=1
                if not rec["example"]:
                    rec["example"]={"case":case,"report":info["report"],"source":info["sourceClosure"],
                                    "siteProjectModuleFunctionBlockNode":example[op]}
    missing=[op for op,r in coverage.items() if not r["executedPrograms"]]
    print("replayed:",len(programs),"programs; reached:",len(ops)-len(missing),"missing:",missing,flush=True)
    inference=local_inference()
    if args.partial:
        return
    need(not missing,"MissingOpCoverage",missing)
    for row in holdout["subjects"]:
        actual=programs.get("heldout/"+row["name"]+"/program",{})
        need(row["status"]=="Accepted" and all(row[k]==actual.get(k) for k in ("revision","artifactHash","validationID")),
             "CoverageHoldoutIdentity",row["name"])
    need(parse(holdout_path.read_bytes())==holdout,"CoverageHoldoutChanged",str(holdout_path))
    need(check()["freezeID"]==frozen and identity()==pinned,"CoverageFreezeChanged",frozen)
    publish(HERE/"results/coverage.json",{"status":"Accepted","freezeID":frozen,"oracle":pinned,"holdoutReportHash":sha(wire(holdout)),"catalogOps":len(ops),
            "qualifiedBuildCases":len(programs),"distinctRevisions":len({p["revision"] for p in programs.values()}),
            "distinctELFImages":len({p["artifactHash"] for p in programs.values()}),
            "scope":"Accepted hosted-program reports plus bounded numeric witness. Present = source/SIR/OIR sites agree. Executed = instrumented semantic steps agree in all 3 interpreters; black-box native stdout/packets, stderr, and exit match. No CPU per-node tracing or universal proof.",
            "localInference":inference,"operations":coverage,"programs":programs})


if __name__=="__main__":
    main()
