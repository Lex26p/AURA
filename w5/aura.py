#!/usr/bin/env python3
"""Command line entry point for building and running standalone AURA images."""
import argparse
import json
import os
from pathlib import Path
import signal
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from w5 import elf
from w5.driver import build
from w5.publish import atomic, clean, locations
from w5.support import Fault, bounded, check, sha, wire
from w5.verification import verify_build


def main():
    parser=argparse.ArgumentParser(prog="aura")
    commands=parser.add_subparsers(dest="command",required=True)
    b=commands.add_parser("build")
    b.add_argument("project",type=Path)
    b.add_argument("--output",type=Path)
    b.add_argument("--target",default="linux-x64")
    b.add_argument("--profile",default="core0")
    b.add_argument("--store",type=Path)
    b.add_argument("--revision")
    b.add_argument("--metrics",type=Path)
    b.add_argument("--diagnostics",type=Path)
    b.add_argument("--keep-intermediates",action="store_true")
    b.add_argument("--reproducible",action="store_true",help="explicitly select the default reproducible profile")
    for name in ("sir","oir","mir","asm","object"):
        b.add_argument("--emit-"+name,action="append_const",const=name,dest="emit")
    for name in ("inspect-elf","verify-build","run","clean"):
        cmd=commands.add_parser(name)
        cmd.add_argument("path",type=Path)
        if name in ("verify-build","run"):
            cmd.add_argument("--build-id")
            cmd.add_argument("--revision")
    args=parser.parse_args()
    try:
        if args.command=="build":
            import resource
            output=args.output or Path("build")/args.project.stem
            stats={}
            result=build(args.project,output,profile=args.profile,target=args.target,store=args.store,
                         keep_intermediates=args.keep_intermediates,revision=args.revision,emit=args.emit or (),metrics=stats)
            stats["peakCompilerKiB"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if args.metrics:
                atomic(args.metrics,wire(stats))
            result={"status":"Accepted","elf":str(output),"manifest":str(locations(output)[1]),"buildID":result["buildID"],
                    "artifactHash":result["artifactHash"]}
        elif args.command=="verify-build":
            result=verify_build(args.path,expected_build_id=args.build_id,expected_revision=args.revision)
        elif args.command=="inspect-elf":
            result={"status":"Accepted","scope":"ELF structure",**elf.inspect_image(bounded(args.path))}
        elif args.command=="clean":
            result=clean(args.path)
        else:
            proof=verify_build(locations(args.path)[1],expected_build_id=args.build_id,expected_revision=args.revision)
            with args.path.open("rb") as stream:
                check(sha(stream.read())==proof["artifactHash"],"ArtifactHashMismatch","opened executable")
                signal.signal(signal.SIGPIPE,signal.SIG_DFL)
                os.execve(stream.fileno(),[str(args.path)],os.environ.copy())
        print(json.dumps(result,sort_keys=True))
        return 0
    except (Fault,elf.ElfFault,OSError,ValueError,RecursionError) as exc:
        if isinstance(exc,Fault):
            report=exc.report()
        elif isinstance(exc,elf.ElfFault):
            report=Fault(exc.code,exc.detail,stage="ELF",status="Unknown" if exc.code=="ResourceLimit" else "Rejected").report()
        else:
            report=Fault("BuildIO" if isinstance(exc,OSError) else "InvalidInput",str(exc),
                         status="Unknown" if isinstance(exc,(OSError,RecursionError)) else "Rejected").report()
        if args.command=="build" and args.diagnostics:
            atomic(args.diagnostics,wire(report))
        print(json.dumps(report,sort_keys=True),file=sys.stderr)
        return 2 if report["status"]=="Unknown" else 1


if __name__=="__main__":
    raise SystemExit(main())
