"""Source-relative translation validation. No call to the OIR builder."""
from w1.wire import Where

from .calls import check_calls, summarize
from .dependencies import check_lowering_dependencies
from .wire import Problem, same

SEMANTIC_FIELDS = ("project", "revision", "root", "sirHash", "projects", "modules", "types",
                   "languageProfile", "targetProfile", "schemaVersions", "importGraph",
                   "exportIndex", "originMap")


def reference(value):
    """Recover the W2 value identity from the operational definition, not its spelling."""
    definition = value["definition"]
    kind = definition["kind"]
    if kind == "parameter":
        return {"param": definition["name"]}
    if kind == "block":
        return {"block": definition["block"], "param": definition["name"]}
    if kind == "operation":
        oid = definition["node"]
        if not oid.startswith("op:"):
            raise Problem("InvalidSSA", "invalid operation identity", actual=oid)
        return {"node": oid[3:], "slot": 0}
    if kind == "literal":
        return definition["literal"]
    raise Problem("InvalidSSA", "edge payload is not a source node operand", actual=kind)


def check_block(target, source, fn, values, roots):
    bid = source["id"]
    base = "/functions/" + "/".join(fn["id"]) + "/blocks/" + bid
    parameters = [{"id": values[v]["definition"]["name"], "type": values[v]["type"]}
                  for v in target["parameters"]]
    same(parameters, source["parameters"], "ordered and typed source block arguments", base + "/parameters", "InvalidSSA")
    snodes = [*source["operations"], source["terminator"]]
    onodes = [*target["operations"], target["terminator"]]
    by_id = {n["origin"]["node"]: n for n in onodes}
    same(sorted(by_id), sorted(n["id"] for n in snodes), "one operational occurrence for each source occurrence",
         base + "/operations", "InvalidOrigin")
    same(target["terminator"]["origin"]["node"], source["terminator"]["id"], "original path terminator",
         base + "/terminator", "InvalidControlFlow")
    for s in snodes:
        node = by_id[s["id"]]
        path = base + "/" + node["id"]
        try:
            same(node["origin"], {**s["origin"], "root": roots[s["origin"]["project"]], "sirNode": s["id"]},
                 "operational occurrence has the selected source origin", path + "/origin", "InvalidOrigin")
            same([node["opcode"], node["version"]], [s["op"], s["version"]],
                 "one registered operational rule per source occurrence", path + "/opcode")
            categories = (("args", "LoweringMismatch"), ("type", "TypeMismatch"),
                          ("callee", "LoweringMismatch"), ("effects", "EffectMismatch"),
                          ("errors", "ErrorMismatch"), ("halts", "ErrorMismatch"),
                          ("memory", "MemoryMismatch"))
            for field, code in categories:
                same(node[field], s[field], "preserve source " + field, path + "/" + field, code)
            same(("regionMap" in node, node.get("regionMap")), ("regionMap" in s, s.get("regionMap")),
                 "preserve call region substitution", path + "/regionMap")
            actual = [{"value": reference(values[o["value"]]), "type": o["type"]} for o in node["operands"]]
            same(actual, s["operands"], "SSA definition corresponds to the precise semantic operand",
                 path + "/operands", "InvalidSSA")
        except Problem as exc:
            exc.at = Where(s["origin"]["revision"], fn["id"][1], fn["id"][2], s["id"])
            raise


def correspond(oir, sir, budget):
    for field in SEMANTIC_FIELDS:
        code = "SnapshotMismatch" if field in ("sirHash", "revision", "root", "project", "projects") else (
            "InvalidOrigin" if field == "originMap" else "LoweringMismatch")
        same(oir[field], sir[field], "pinned semantic field " + field, "/" + field, code)
    same([f["id"] for f in oir["functions"]], [s["id"] for s in sir["functions"]],
         "all qualified functions in canonical order", "/functions")
    roots = {p["input"]["id"]: p["root"] for p in sir["projects"]}
    summaries = summarize(sir["functions"], operational=False, budget=budget)
    count = 0
    for fn, sf in zip(oir["functions"], sir["functions"], strict=True):
        base = "/functions/" + "/".join(sf["id"])
        for field, code in (("signature", "TypeMismatch"), ("entry", "InvalidControlFlow"),
                            ("effects", "EffectMismatch"), ("memory", "MemoryMismatch"), ("stack", "LoweringMismatch")):
            same(fn[field], sf[field], "preserve function " + field, base + "/" + field, code)
        same({k: v for k, v in fn["cfg"].items() if k != "backedges"}, sf["flow"],
             "exact source control flow and dominance", base + "/cfg", "InvalidControlFlow")
        same([b["id"] for b in fn["blocks"]], [b["id"] for b in sf["blocks"]],
             "retain all source blocks, including unreachable blocks", base + "/blocks", "InvalidControlFlow")
        values = {v["id"]: v for v in fn["values"]}
        for target, source in zip(fn["blocks"], sf["blocks"], strict=True):
            check_block(target, source, fn, values, roots)
            count += len(source["operations"]) + 1
        check_calls(fn, summaries)
        check_lowering_dependencies(fn, sf, budget)
    return {"rule": "Core0.SIR1-OIR1/1", "functions": len(oir["functions"]), "sourceOccurrences": count,
            "obligations": ["control-and-guards", "SSA-and-edge-payloads", "typed-results", "memory-and-rights",
                            "first-error-and-halt", "external-actions", "publication-order", "source-provenance"]}
