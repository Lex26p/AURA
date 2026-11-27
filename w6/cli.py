"""AURA W6 offline validation commands."""
import argparse
import json
from pathlib import Path
import resource
import sys
from .common import BASE, ROOT, Issue, Snapshot, parse, sha, wire
from . import evidence
from .pipeline import STAGES, locate, validate


def select(path, supplied_source):
    path=Path(path)
    if path.suffix==".cj1":
        source=path
        if supplied_source and Path(supplied_source).resolve()!=path.resolve():
            raise Issue("AmbiguousSelection",str(path))
        revision=parse(Snapshot().read(source))["revisionID"]
        for folder in (ROOT/"w5/artifacts/programs",BASE/"artifacts/generated",BASE/"artifacts/numeric",ROOT/"w5/artifacts/numeric"):
            for manifest in sorted(folder.glob("*/*.manifest.json")):
                if parse(Snapshot().read(manifest)).get("revision")==revision:
                    return manifest,source
        raise Issue("BuildUnavailable","supply a retained W5 build and --source", "Unknown")
    return path,supplied_source


def main():
    parser=argparse.ArgumentParser(prog="aura validate",description="Independent Linux Core0 evidence verifier")
    parser.add_argument("command",choices=["validate"])
    parser.add_argument("artifact",nargs="?")
    options=parser.add_mutually_exclusive_group()
    options.add_argument("--stage",choices=STAGES)
    options.add_argument("--full",type=Path)
    options.add_argument("--generate",choices=["core0"])
    options.add_argument("--report")
    options.add_argument("--reproducibility",type=Path)
    options.add_argument("--mutations",type=Path)
    parser.add_argument("--source",type=Path)
    parser.add_argument("--store",type=Path,default=BASE/"results/evidence")
    parser.add_argument("--seed",type=int,default=37035)
    parser.add_argument("--fresh",action="store_true")
    parser.add_argument("--output",type=Path)
    args=parser.parse_intermixed_args()
    resource.setrlimit(resource.RLIMIT_AS,(1024<<20,1024<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(240,245))
    try:
        if args.report:
            report=evidence.fetch(args.store,args.report)
        elif args.generate:
            from .gen_recipes import positive
            from w1.wire import cj1
            pkg,_=positive(0,seed=args.seed)
            raw=cj1.encode(pkg)
            if args.output:
                args.output.write_bytes(raw)
            report={"status":"Accepted","seed":args.seed,"revision":pkg["revisionID"],"sourceHash":sha(raw),"program":parse(raw)}
        elif args.reproducibility:
            from .repro import check
            report=check(args.reproducibility)
        elif args.mutations:
            from .adversarial import mutate_build
            manifest,source=select(args.mutations,args.source)
            report=mutate_build(manifest,source)
        else:
            path=args.full or args.artifact
            if not path:
                parser.error("provide the build manifest, executable, retained artifact or project")
            p,source=select(path,args.source)
            report=validate(p,source=source,stage=args.stage or "execution",store=args.store,fresh=args.fresh)
        if args.output and not args.generate:
            evidence.publish(args.output,report)
        print(json.dumps(report,ensure_ascii=False))
        return {"Accepted":0,"Rejected":1,"Unknown":2}[report["status"]]
    except (Issue,OSError,MemoryError,RecursionError,KeyError,ValueError,TypeError) as exc:
        status=getattr(exc,"status","Unknown")
        print(json.dumps({"status":status,"diagnostic":{"code":getattr(exc,"code","InputOrResource"),"detail":str(exc)}},ensure_ascii=False))
        return 2 if status=="Unknown" else 1


if __name__=="__main__":
    raise SystemExit(main())

