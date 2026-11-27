#!/usr/bin/env python3
"""AURA bootstrap command line for OIR/1."""
import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from w2.artifact import read_sir
from w3.api import build, validate, verify_lowering
from w3.validation import INPUT_ERRORS, as_problem
from w3.wire import DEFAULT_BUDGET, Problem, read_oir


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aura")
    commands = parser.add_subparsers(dest="family", required=True)
    actions = commands.add_parser("oir").add_subparsers(dest="action", required=True)
    for name in ("build", "export", "validate", "verify", "inspect"):
        cmd = actions.add_parser(name)
        cmd.add_argument("input", type=Path)
        cmd.add_argument("--budget", type=int, default=DEFAULT_BUDGET)
        cmd.add_argument("--sir-hash", help="externally selected digest of an accepted W2 result")
        if name in ("validate", "inspect"):
            cmd.add_argument("--source", type=Path, help="accepted SIR/1 artifact")
        if name == "verify":
            cmd.add_argument("oir", type=Path)
    ns = parser.parse_args(argv)
    options = {"expected_sir_hash": ns.sir_hash, "budget": ns.budget}
    try:
        if ns.action in ("build", "export"):
            result = build(read_sir(ns.input), **options)
            sys.stdout.buffer.write(result.export_result())
            return 0
        if ns.action == "verify":
            verdict = verify_lowering(read_sir(ns.input), read_oir(ns.oir), **options)
        else:
            image = read_oir(ns.input)
            source = read_sir(ns.source) if ns.source else None
            verdict = validate(image, source, **options)
            if ns.action == "inspect" and (verdict["status"] == "Accepted" or
                    verdict.get("diagnostic", {}).get("code") == "InvalidEvidence"):
                print(json.dumps({"format": image["format"], "oirHash": image["oirHash"],
                                  "sirHash": image["sirHash"], "revision": image["revision"],
                                  "root": image["root"], "validation": verdict,
                                  "functions": [{"id": f["id"], "blocks": len(f["blocks"]),
                                                 "edges": len(f["edges"]), "values": len(f["values"])}
                                                for f in image["functions"]]}, sort_keys=True))
                return 0
    except OSError as exc:
        verdict = Problem("MissingObject", "cannot open artifact", actual=str(exc)).report()
    except INPUT_ERRORS as exc:
        verdict = as_problem(exc).report()
    stream = sys.stderr if ns.action in ("build", "export") else sys.stdout
    print(json.dumps(verdict, sort_keys=True), file=stream)
    return {"Accepted": 0, "Rejected": 1, "Unknown": 2}[verdict["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
