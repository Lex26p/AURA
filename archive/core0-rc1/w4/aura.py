#!/usr/bin/env python3
"""MIR construction, inspection and independent x86-64 artifact verification."""
import argparse
import json
import sys
from pathlib import Path
if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from w3.wire import read_oir
from w4.api import build, validate, verify_lowering
from w4.codegen import emit, validate_artifact
from w4.wire import DEFAULT_BUDGET, ERRORS, MAX_BYTES, Problem, mir_hash, problem, read_mir, same


def main(argv=None):
    parser=argparse.ArgumentParser(prog="aura")
    families=parser.add_subparsers(dest="family",required=True)
    for name,actions in (("mir",("build","export","validate","verify","inspect")),("codegen",("x86_64","validate"))):
        sub=families.add_parser(name).add_subparsers(dest="action",required=True)
        for action in actions:
            cmd=sub.add_parser(action)
            cmd.add_argument("input",type=Path)
            cmd.add_argument("--budget",type=int,default=DEFAULT_BUDGET)
            if name=="mir": cmd.add_argument("--oir-hash",help="externally selected digest of an accepted W3 result")
            else: cmd.add_argument("--mir-hash",help="externally selected digest of an accepted W4 result")
            if action in ("validate","inspect"): cmd.add_argument("--source",type=Path)
            if action=="verify": cmd.add_argument("mir",type=Path)
    n=parser.parse_args(argv)
    streaming=n.action in ("build","export","x86_64")
    try:
        if n.family=="mir":
            opts={"expected_oir_hash":n.oir_hash,"budget":n.budget}
            if n.action in ("build","export"):
                sys.stdout.buffer.write(build(read_oir(n.input),**opts).export_result())
                return 0
            if n.action=="verify":
                verdict=verify_lowering(read_oir(n.input),read_mir(n.mir),**opts)
            else:
                m=read_mir(n.input);o=read_oir(n.source) if n.source else None
                verdict=validate(m,o,**opts)
                if n.action=="inspect" and (verdict["status"]=="Accepted" or verdict.get("diagnostic",{}).get("code")=="InvalidEvidence"):
                    print(json.dumps({"validation":verdict,"mirHash":m["mirHash"],"oirHash":m["oirHash"],"abi":m["abi"],
                                      "functions":[{"id":f["id"],"symbol":f["symbol"],"frameBytes":f["plan"]["frameBytes"],
                                                    "blocks":len(f["blocks"])} for f in m["functions"]]},sort_keys=True))
                    return 0
        else:
            if n.mir_hash is None:raise Problem("InvalidEvidence","accepted MIRHash required","/mirHash")
            if n.action=="validate" and n.source is None:raise Problem("InvalidEvidence","source MIR required","/source")
            m=read_mir(n.input if n.action=="x86_64" else n.source)
            same(mir_hash(m),n.mir_hash,"externally selected MIR","/mirHash","SnapshotMismatch")
            if n.action=="x86_64":
                sys.stdout.buffer.write(emit(m).encode("utf8"))
                return 0
            with n.input.open("rb") as stream:
                artifact=stream.read(MAX_BYTES+1)
            verdict=validate_artifact(artifact,m)
    except ERRORS as exc:
        verdict=problem(exc).report()
    print(json.dumps(verdict,sort_keys=True),file=sys.stderr if streaming else sys.stdout)
    return {"Accepted":0,"Rejected":1,"Unknown":2}[verdict["status"]]


if __name__=="__main__":
    raise SystemExit(main())
