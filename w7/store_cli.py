"""Owner-facing local SQLite store command line."""
from argparse import ArgumentParser
from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
import sys
from w1.wire import Failure, LIMIT
from w7.store import Pin, Store
from w5.support import Fault


def parser():
    p = ArgumentParser(prog="python3 -m w7.store")
    commands = p.add_subparsers(dest="command", required=True)
    for command in ("import","pin","read","patch","export","build"):
        s = commands.add_parser(command)
        s.add_argument("database", type=Path)
        if command == "import":
            s.add_argument("source", type=Path)
            s.add_argument("--request", required=True)
            s.add_argument("--base", help="expected previous RevisionID; omit for project creation")
        else:
            s.add_argument("project")
            s.add_argument("--revision", required=command == "patch")
            if command in ("export","build"):
                s.add_argument("destination", type=Path)
            if command in ("patch","read"):
                s.add_argument("module")
                s.add_argument("definition")
            if command == "read":
                s.add_argument("--part", choices=("signature","function","block"), default="function")
                s.add_argument("--block")
            if command == "patch":
                s.add_argument("block")
                s.add_argument("node")
                s.add_argument("replacement", type=Path)
                s.add_argument("--module-hash", required=True)
                s.add_argument("--request", required=True)
    return p


def read_bytes(path):
    with path.open("rb") as f:
        data = f.read(LIMIT["maxDocumentBytes"] + 1)
    if len(data) > LIMIT["maxDocumentBytes"]:
        raise ValueError("ResourceLimit")
    return data


def main():
    args = parser().parse_args()
    try:
        from w1.wire import decode, Where
        with Store(args.database) as db:
            if args.command == "import":
                raw = read_bytes(args.source)
                project = decode(raw, Where())["project"]["id"]
                expected = db.pin(project,revision=args.base) if args.base else None
                result = db.publish(raw,expected=expected,request_id=args.request)
            else:
                pin = db.pin(args.project, revision=args.revision)
                if args.command == "pin":
                    result = pin
                elif args.command == "export":
                    result = {"source":str(db.export(pin,args.destination)), "pin":asdict(pin)}
                elif args.command == "build":
                    result = db.build(pin, args.destination, keep_intermediates=True)
                elif args.command == "patch":
                    result = db.patch_node(pin,args.module,args.definition,args.block,args.node,
                                           decode(read_bytes(args.replacement), Where()),
                                           expected_module_hash=args.module_hash, request_id=args.request)
                else:
                    result = db.read(pin,args.module,args.definition,part=args.part,block=args.block)
        print(json.dumps(asdict(result) if isinstance(result,Pin) else result,ensure_ascii=False))
        return 0
    except (Failure, Fault, OSError, ValueError, sqlite3.Error, KeyError, TypeError) as exc:
        report = exc.report() if hasattr(exc,"report") else {"status":"Rejected","diagnostic":str(exc)}
        print(json.dumps(report,ensure_ascii=False),file=sys.stderr)
        return 1
