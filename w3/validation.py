"""Independent OIR admission: graph, source memory evidence, dependencies and translation."""
import json
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator

from w1.wire import Failure, Where, cj1
from w2.certificates import check_memory

from .calls import check_calls, summarize
from .dependencies import check_dependencies
from .lowering import correspond
from .ssa_check import verify_graph
from .wire import FORMAT, LOWERING, MAX_BYTES, Problem, bounded_tree, oir_hash, same


@cache
def schema():
    path = Path(__file__).with_name("oir-1.schema.json")
    return Draft202012Validator(json.loads(path.read_bytes()))


def memory_evidence(fn, index, ctx):
    # Memory proofs describe program points in *source* order. A legal independent
    # schedule retains their witnesses; operational ordering is checked separately.
    declarations = {b["block"]: b for b in index["blocks"]}
    blocks = []
    for b in fn["blocks"]:
        original = declarations.get(b["id"])
        if original is None:
            raise Problem("InvalidOrigin", "missing source block", "/originMap", actual=b["id"])
        names = {n["origin"]["node"]: n for n in b["operations"]}
        if (sorted(names) != sorted(original["operations"]) or
                b["terminator"]["origin"]["node"] != original["terminator"]):
            raise Problem("InvalidOrigin", "source occurrence coverage", "/originMap", actual=b["id"])
        blocks.append({"id": b["id"], "operations": [names[n] for n in original["operations"]],
                       "terminator": b["terminator"]})
    check_memory({"entry": fn["entry"], "flow": fn["cfg"], "memory": fn["memory"], "blocks": blocks}, ctx)


def check_header(oir, source):
    same(oir.get("format"), FORMAT, "supported operational format", "/format", "InvalidOIR")
    same(oir.get("lowering"), LOWERING, "supported translation rules", "/lowering", "InvalidOIR")
    if source is not None:
        for field in ("project", "revision", "root", "sirHash"):
            same(oir.get(field), source[field], "separately selected semantic input", "/" + field, "SnapshotMismatch")
    same(oir.get("oirHash"), oir_hash(oir), "domain-separated OIR digest", "/oirHash", "Integrity")


def check_artifact(oir, source, budget):
    bounded_tree(oir, budget)
    if not isinstance(oir, dict):
        raise Problem("InvalidOIR", "operational artifact must be an object")
    check_header(oir, source)
    if len(cj1.wire(oir)) > MAX_BYTES:
        raise Problem("ResourceLimit", "OIR exceeds serialized byte budget")
    projects = {p["input"]["id"]: p for p in oir["projects"]}
    origin_index = {(o["project"], o["module"], o["definition"]): o for o in oir["originMap"]}
    seen = set()
    units = 0
    for fn in oir["functions"]:
        identity = tuple(fn["id"])
        if identity in seen:
            raise Problem("InvalidOIR", "duplicate qualified function", "/functions", actual=identity)
        seen.add(identity)
        if len(identity) != 3 or identity not in origin_index or identity[0] not in projects:
            raise Problem("InvalidOrigin", "qualified function source missing", "/functions", actual=identity)
        owner = projects[identity[0]]
        context = Where(owner["revision"], identity[1], identity[2])
        try:
            units += 1 + len(fn["edges"]) + len(fn["values"]) + len(fn["blocks"])
            for b in fn["blocks"]:
                if not isinstance(b.get("terminator"), dict):
                    raise Problem("InvalidCFG", "block must have a terminator", "/blocks/" + b["id"] + "/terminator")
                for n in [*b["operations"], b["terminator"]]:
                    units += 1 + sum(len(items) for items in n["dependencies"].values())
                    if units > budget:
                        raise Problem("ResourceLimit", "total operational graph budget", "/functions", budget, units)
                    origin = n["origin"]
                    same([origin["project"], origin["module"], origin["definition"], origin["block"],
                          origin["revision"], origin["root"], origin["node"], origin["op"], origin["version"]],
                         [*identity, b["id"], owner["revision"], owner["root"], origin["sirNode"],
                          n["opcode"], n["version"]], "origin belongs to this source occurrence",
                         "/nodes/" + n["id"] + "/origin", "InvalidOrigin")
            verify_graph(fn, budget)
            memory_evidence(fn, origin_index[identity], context)
            check_dependencies(fn, budget)
        except Problem as exc:
            exc.at = context
            raise
    if len(seen) != len(oir["functions"]):
        raise Problem("InvalidOIR", "duplicate functions", "/functions")
    summaries = summarize(oir["functions"], operational=True, budget=budget)
    for fn in oir["functions"]:
        check_calls(fn, summaries)
    issue = next(schema().iter_errors(oir), None)
    if issue is not None:
        path = "/" + "/".join(str(p) for p in issue.absolute_path)
        raise Problem("InvalidOIR", "OIR/1 schema: " + str(issue.validator), path,
                      expected=issue.validator_value)
    if source is None:
        raise Problem("InvalidEvidence", "source-relative obligations require an accepted pinned SIR", "/sirHash")
    witness = correspond(oir, source, budget)
    return {"status": "Accepted", "revision": oir["revision"], "root": oir["root"],
            "sirHash": oir["sirHash"], "oirHash": oir["oirHash"], "witness": witness}


def as_problem(exc):
    if isinstance(exc, Problem):
        return exc
    if isinstance(exc, Failure):
        item = exc.item
        issue = Problem(item["code"], item["rule"], item["field"], item["expected"], item["actual"])
        issue.at = Where(item["revision"], item["module"], item["definition"], item["node"])
        return issue
    if isinstance(exc, RecursionError):
        return Problem("ResourceLimit", "operational nesting budget")
    return Problem("InvalidOIR", "malformed operational or semantic object", actual=str(exc))


INPUT_ERRORS = (Failure, Problem, KeyError, TypeError, ValueError, IndexError, AttributeError,
                StopIteration, RecursionError, OverflowError)
