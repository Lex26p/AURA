#!/usr/bin/env python3
"""aura frontend {check,inspect,resolve,export} INPUT"""
import argparse
import json
import sys
from pathlib import Path

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from w1 import frontend
from w1.wire import Failure, Where


def main(argv=None):
    cli=argparse.ArgumentParser(prog="aura")
    group=cli.add_subparsers(dest="group",required=True).add_parser("frontend")
    sub=group.add_subparsers(dest="action",required=True)
    for name in ("check","inspect","resolve","export"):
        parser=sub.add_parser(name)
        parser.add_argument("input",type=Path)
        parser.add_argument("--revision",help="independent detached RevisionID or required HEAD")
        parser.add_argument("--manifest-hash",help="expected SHA-256 of input file (mandatory for B0)")
        parser.add_argument("--store",type=Path,help="directory with content-addressed objects for external locks")
        if name=="inspect": parser.add_argument("--interface-hash",help="inspect an already pinned public view only")
        if name=="export": parser.add_argument("--view",nargs=2,metavar=("MODULE","VIEW"))
    args=cli.parse_args(argv)
    try:
        if getattr(args,"interface_hash",None):
            print(json.dumps(frontend.read_interface(args.input,args.interface_hash),ensure_ascii=False,sort_keys=True))
            return 0
        pinned=frontend.pin(args.input,revision=args.revision,manifest_hash=args.manifest_hash,store=args.store)
        result=frontend.resolve(pinned,export_view=getattr(args,"view",None))
        if args.action=="export":
            sys.stdout.buffer.write(result if isinstance(result,bytes) else result.export_result())
        else:
            obj=result.inspect()
            if args.action=="check":
                obj={k:obj[k] for k in ("status","revision","root","generation")}
            if args.action=="resolve":
                model=result.model()
                obj.update({k:model[k] for k in ("importGraph","resolvedDefinitions","exportIndex","originMap")})
            print(json.dumps(obj,ensure_ascii=False,sort_keys=True))
        return 0
    except Failure as exc:
        report=exc.report()
    except (ValueError,RecursionError,UnicodeError,OSError) as exc:
        code="ResourceLimit" if isinstance(exc,RecursionError) else "InvalidCJ1"
        report=Failure(code,"open",Where(),"invalid or unavailable input",None,str(exc)).report()
    print(json.dumps(report,ensure_ascii=True,sort_keys=True),file=sys.stderr)
    return 1


if __name__=="__main__":
    sys.exit(main())
