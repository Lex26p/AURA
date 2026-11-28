#!/usr/bin/env python3
"""Bootstrap CLI for semantic compilation and independent SIR inspection."""
import argparse
import json
import sys
from pathlib import Path

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from w1 import frontend
from w1.wire import Failure, Where
from w2.artifact import DEFAULT_BUDGET, read_sir
from w2.semantic import compile_result
from w2.validator import validate_sir


def args_for_source(parser):
    parser.add_argument("--revision",help="trusted detached RevisionID or required HEAD")
    parser.add_argument("--store",type=Path,help="content-addressed store for W1 locks")
    parser.add_argument("--manifest-hash",help="trusted B0 manifest digest")


def main(argv=None):
    parser=argparse.ArgumentParser(prog="aura")
    groups=parser.add_subparsers(dest="group",required=True)
    for name,actions in (("semantic",("check","types","ownership","effects","export")),
                         ("sir",("build","validate","inspect"))):
        sub=groups.add_parser(name).add_subparsers(dest="action",required=True)
        for action in actions:
            cmd=sub.add_parser(action)
            cmd.add_argument("input",type=Path)
            args_for_source(cmd)
            cmd.add_argument("--budget",type=int,default=DEFAULT_BUDGET)
            if action in ("validate","inspect"): cmd.add_argument("--source",type=Path,help="independent W1 input for origin verification")
    args=parser.parse_args(argv)

    def load(path):
        return frontend.load(path,revision=args.revision,manifest_hash=args.manifest_hash,store=args.store)

    try:
        if args.action in ("validate","inspect"):
            sir=read_sir(args.input)
            source=load(args.source) if args.source else None
            verdict=validate_sir(sir,source,budget=args.budget)
            if args.action=="validate" or verdict["status"]=="Rejected":
                reply=verdict
            else:
                reply={"validation":verdict,"format":sir["format"],"revision":sir["revision"],"sirHash":sir["sirHash"],
                       "functions":[fn["id"] for fn in sir["functions"]]}
            print(json.dumps(reply,ensure_ascii=True,sort_keys=True))
            if args.action=="inspect" and verdict.get("diagnostic",{}).get("code")=="InvalidEvidence": return 0
            return {"Accepted":0,"Rejected":1,"Unknown":2}[verdict["status"]]
        product=compile_result(load(args.input),budget=args.budget)
        if args.action in ("build","export"):
            sys.stdout.buffer.write(product.export_result())
            return 0
        sir=product.model()
        reply={"status":"Accepted","revision":product.revision,"root":product.root,"sirHash":product.sir_hash}
        if args.action=="types":
            reply.update(types=sir["types"],signatures=[{"id":f["id"],"signature":f["signature"]} for f in sir["functions"]])
        elif args.action=="ownership":
            reply["functions"]=[{"id":f["id"],"memory":f["memory"],
                                 "nodes":[{"id":n["id"],"memory":n["memory"]} for b in f["blocks"]
                                          for n in b["operations"]+[b["terminator"]]]} for f in sir["functions"]]
        elif args.action=="effects":
            reply["functions"]=[{"id":f["id"],"effects":f["effects"]} for f in sir["functions"]]
        print(json.dumps(reply,ensure_ascii=True,sort_keys=True))
        return 0
    except Failure as exc:
        error=exc.report()
        if exc.item["code"]=="ResourceLimit": error["status"]="Unknown"
    except (OSError,RecursionError) as exc:
        code="ResourceLimit" if isinstance(exc,RecursionError) else "MissingObject"
        error=Failure(code,"open",Where(),"input unavailable or over budget",None,str(exc)).report()
        if code=="ResourceLimit": error["status"]="Unknown"
    print(json.dumps(error,ensure_ascii=True,sort_keys=True),file=sys.stderr)
    return 2 if error["status"]=="Unknown" else 1


if __name__=="__main__":
    sys.exit(main())
