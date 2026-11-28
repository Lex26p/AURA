"""Core0 operational graph construction. Each ID below is local to one qualified function.

The source identifier alphabet excludes ':'. Distinct domains for operations, values,
edges and success payloads therefore remain injective even when source names coincide.
"""
from w1.wire import FORMS, OPS
from .wire import Problem


def node_id(name):
    return "op:" + name


def value_id(ref):
    if "node" in ref:
        return "v:" + ref["node"]
    if "block" in ref:
        return "arg:" + ref["block"] + ":" + ref["param"]
    if "param" in ref:
        return "p:" + ref["param"]
    tag, raw = next(iter(ref.items()))
    content = str(raw).lower() if isinstance(raw, bool) else str(raw)
    return "lit:" + tag + ":" + content


def use_key(use):
    if "node" in use:
        return (0, use["node"], use["operand"])
    return (1, use["edge"], use["argument"])


def arms(op, args):
    """All static arms, including identical destinations with different arguments."""
    if op == "br":
        yield "jump", args[0]
    elif op == "condbr":
        yield "true", args[1]
        yield "false", args[2]
    elif op in ("matchResult", "enum.match"):
        for case in args[1]:
            yield case["tag"], case["edge"]
    elif op == "result.propagate":
        yield "Ok", args[1]
    elif op in ("array.read", "array.write"):
        yield "Ok", args[-2]
        yield "Bounds", args[-1]


def payload_type(op, arm, input_type):
    if arm != "Ok":
        return None
    if op in ("matchResult", "result.propagate"):
        return FORMS[input_type["result"]]["payload"]
    if op == "array.read":
        array = input_type.get("place", input_type.get("to", input_type))
        return array["element"]
    return None


class Meter:
    def __init__(self, limit, field):
        self.left = limit
        self.field = field
        if type(limit) is not int or limit <= 0:
            raise Problem("ResourceLimit", "positive OIR graph budget", field)

    def spend(self, amount=1):
        self.left -= amount
        if self.left < 0:
            raise Problem("ResourceLimit", "OIR graph work budget", self.field)


def dfs(entry, successors, spend):
    """Sorted successors, DFS back arcs and reverse postorder; no Python recursion."""
    active = {entry}
    seen = {entry}
    pending = [(entry, iter(successors[entry]))]
    back = set()
    postorder = []
    while pending:
        spend()
        parent, children = pending[-1]
        child = next(children, None)
        if child is None:
            active.remove(parent)
            postorder.append(parent)
            pending.pop()
        elif child in active:
            back.add((parent, child))
        elif child not in seen:
            seen.add(child)
            active.add(child)
            pending.append((child, iter(successors[child])))
    return list(reversed(postorder)), back


def build_function(sfn, sir, budget=100000):
    """Lower a verified W2 function, reusing its semantic flow and memory witnesses."""
    field = "/functions/" + "/".join(sfn["id"])
    meter = Meter(budget, field)
    key = sfn["id"]
    project = next(p for p in sir["projects"] if p["input"]["id"] == key[0])
    blocks = []
    values = {}
    edges = []
    incoming = {b["id"]: [] for b in sfn["blocks"]}
    cfg = dict(sfn["flow"])
    _, backward = dfs(sfn["entry"], cfg["successors"], meter.spend)
    reachable = set(cfg["reachable"])
    uses = {}

    def define(vid, typ, definition):
        meter.spend()
        if vid in values:
            if values[vid]["definition"] != definition or values[vid]["type"] != typ:
                raise Problem("InvalidSSA", "conflicting value definitions in SIR", field, vid)
        else:
            values[vid] = {"id": vid, "type": typ, "definition": definition, "uses": []}
        return vid

    def use(vid, site):
        meter.spend()
        uses.setdefault(vid, []).append(site)

    for p in sfn["signature"]["parameters"]:
        define(value_id({"param": p["id"]}), p["type"], {"kind": "parameter", "name": p["id"]})
    for block in sfn["blocks"]:
        bid = block["id"]
        parameters = [define(value_id({"block": bid, "param": p["id"]}), p["type"],
                             {"kind": "block", "block": bid, "name": p["id"]}) for p in block["parameters"]]
        ops = []
        for sn in [*block["operations"], block["terminator"]]:
            meter.spend()
            op, name = sn["op"], sn["id"]
            if op not in OPS or sn["version"] != OPS[op]["version"]:
                raise Problem("UnknownRequiredOp", "no operational rule for SIR opcode and version", field, None, op)
            oid = node_id(name)
            operands = []
            for i, operand in enumerate(sn["operands"]):
                ref, typ = operand["value"], operand["type"]
                vid = value_id(ref)
                if vid.startswith("lit:") and vid not in values:
                    define(vid, typ, {"kind": "literal", "literal": ref})
                use(vid, {"node": oid, "operand": i})
                operands.append({"value": vid, "type": typ})
            result = None
            if sn["type"] is not None:
                result = define(value_id({"node": name}), sn["type"], {"kind": "operation", "node": oid})
            origin = {**sn["origin"], "root": project["root"], "sirNode": name}
            node = {k: sn[k] for k in ("args", "version", "type", "callee", "effects", "errors", "halts", "memory")}
            if "regionMap" in sn:
                node["regionMap"] = sn["regionMap"]
            node.update(id=oid, opcode=op, origin=origin, result=result, operands=operands,
                        dependencies={"data": [operand["value"] for operand in operands]})
            ops.append(node)
        term = ops.pop()
        outgoing = []
        for arm, target in arms(term["opcode"], term["args"]):
            meter.spend()
            dest = target["target"]
            eid = "edge:" + term["origin"]["node"] + ":" + arm
            arguments = []
            first = term["operands"][0]["type"] if term["operands"] else None
            typ = payload_type(term["opcode"], arm, first)
            if typ is not None:
                arguments.append(define("payload:" + eid, typ, {"kind": "payload", "edge": eid, "node": term["id"]}))
            arguments.extend(value_id(ref) for ref in target["args"])
            for i, vid in enumerate(arguments):
                use(vid, {"edge": eid, "argument": i})
            edges.append({"id": eid, "from": bid, "to": dest, "arm": arm, "arguments": arguments,
                          "backedge": (bid, dest) in backward})
            outgoing.append(eid)
            incoming[dest].append(eid)
        blocks.append({"id": bid, "parameters": parameters, "incoming": incoming[bid],
                       "outgoing": outgoing, "operations": ops, "terminator": term})
    for vid, sites in uses.items():
        if vid not in values:
            raise Problem("InvalidSSA", "use without a definition in verified SIR", field, None, vid)
        values[vid]["uses"] = sorted(sites, key=use_key)
    live_edges = {e["id"] for e in edges if e["from"] in reachable}
    for b in blocks:
        b["incoming"].sort()
        active = [eid for eid in b["incoming"] if eid in live_edges]
        for node in [*b["operations"], b["terminator"]]:
            meter.spend(1 + len(active))
            node["dependencies"]["control"] = {"block": b["id"], "incoming": active}
    cfg["backedges"] = sorted(e["id"] for e in edges if e["backedge"])
    result = {k: sfn[k] for k in ("id", "signature", "entry", "effects", "stack", "memory")}
    result.update(cfg=cfg, values=[values[v] for v in sorted(values)], edges=edges, blocks=blocks)
    return result


def check_function(fn, budget=100000):
    from .ssa_check import verify_graph
    verify_graph(fn, budget)
