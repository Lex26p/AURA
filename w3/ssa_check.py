"""Independent checker for the serialized OIR CFG and SSA witness.

It walks the submitted edges and value table. It never calls the graph builder
and never takes a dominator or use list on trust.
"""
import re
from collections import defaultdict

from w1.wire import FORMS, OPS, cj1
from .graph import Meter, arms, dfs, node_id, payload_type, use_key, value_id
from .wire import Problem

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SCALARS = {"U8", "U32", "Unit", "Bool"}
TAGS = {"bool": "Bool", "unit": "Unit", "u8": "U8", "u32": "U32"}


def need(test, code, rule, field, expected=None, actual=None):
    if not test:
        raise Problem(code, rule, field, expected, actual)


def exact(a, b):
    """Preserve wire distinctions (notably True versus 1 inside type records)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, (list, dict)):
        return cj1.wire(a) == cj1.wire(b)
    return a == b


def indexed(records, name, code, field):
    out = {}
    for row in records:
        ident = row[name]
        need(ident not in out, code, "unique " + name, field, None, ident)
        out[ident] = row
    return out


def typed(t, at, meter):
    """An OIR value names a resolved type. W2 owns nominal declarations and layout."""
    while isinstance(t, dict):
        meter.spend()
        keys = set(t)
        if keys == {"nominal"}:
            q = t["nominal"]
            need(set(q) == {"project", "module", "def"} and all(NAME.fullmatch(x) for x in q.values()),
                 "TypeMismatch", "qualified nominal value type", at)
            return
        if keys == {"result"}:
            need(t["result"] in FORMS, "TypeMismatch", "registered value Result", at)
            return
        if keys == {"ref", "region", "to"} and t["ref"] in ("read","write") and isinstance(t["region"], str):
            t = t["to"]
        elif keys == {"array","element"} and type(t["array"]) is int and t["array"] >= 0:
            t = t["element"]
        elif keys == {"place"}:
            t = t["place"]
        else:
            raise Problem("TypeMismatch", "well-formed resolved value type", at, None, t)
    need(isinstance(t,str) and t in SCALARS, "TypeMismatch", "resolved scalar value type", at, None, t)


def ref_id(ref, at):
    keys = set(ref)
    if keys == {"node","slot"}:
        good = type(ref["slot"]) is int and ref["slot"] == 0 and NAME.fullmatch(ref["node"])
    elif keys in ({"param"}, {"param","block"}):
        good = all(NAME.fullmatch(part) for part in ref.values())
    else:
        code, raw = next(iter(ref.items()))
        good = len(keys) == 1 and (
            (code == "unit" and raw is True) or (code == "bool" and type(raw) is bool) or
            (code in ("u8","u32") and type(raw) is int and 0 <= raw < (256 if code == "u8" else 1 << 32)))
    need(good, "InvalidSSA", "canonical SSA operand designator", at, None, ref)
    return value_id(ref)


def argument_refs(wire, args):
    for shape, a in zip(wire, args, strict=True):
        if shape == "v":
            yield a
        elif shape == "values":
            yield from a
        elif shape == "fields":
            yield from (item["value"] for item in a)
        elif shape == "edge":
            yield from a["args"]
        elif shape == "cases":
            for case in a:
                yield from case["edge"]["args"]


def dominators(order, pred, spend):
    """Compute immediate dominators by intersection in reverse postorder."""
    rank = {b: i for i, b in enumerate(order)}
    root = order[0]
    parent = {root: root}
    changed = True
    while changed:
        changed = False
        for b in order[1:]:
            ancestors = iter(p for p in pred[b] if p in parent)
            d = next(ancestors)
            for p in ancestors:
                while d != p:
                    spend()
                    if rank[d] > rank[p]:
                        d = parent[d]
                    else:
                        p = parent[p]
            spend()
            if parent.get(b) != d:
                parent[b] = d
                changed = True
    parent[root] = None
    return parent


def dominator_intervals(parent, entry):
    children = defaultdict(list)
    for b, p in parent.items():
        if p is not None:
            children[p].append(b)
    stack = [(entry, False)]
    first = {}
    last = {}
    while stack:
        b, done = stack.pop()
        if done:
            last[b] = len(first)
        else:
            first[b] = len(first)
            stack.append((b, True))
            stack.extend((c, False) for c in children[b])
    return first, last


def verify_graph(fn, budget):
    field = "/functions/" + "/".join(fn["id"])
    meter = Meter(budget, field)
    meter.spend(sum(len(fn[key]) for key in ("blocks","values","edges")))
    blocks = indexed(fn["blocks"], "id", "InvalidCFG", field + "/blocks")
    values = indexed(fn["values"], "id", "InvalidSSA", field + "/values")
    edges = indexed(fn["edges"], "id", "InvalidCFG", field + "/edges")
    entry = fn["entry"]
    need(entry in blocks and not blocks[entry]["parameters"], "InvalidCFG", "unique entry without block arguments", field)
    expected_defs = {}
    sites = defaultdict(list)
    locations = {}
    outgoing = defaultdict(list)
    incoming = defaultdict(list)
    used_edges = set()

    def bind(vid, d, typ, at):
        meter.spend()
        need(vid in values, "InvalidSSA", "missing SSA value definition", at, vid)
        need(vid not in expected_defs or d["kind"] == "literal", "InvalidSSA", "single definition", at, vid)
        expected_defs[vid] = d
        item = values[vid]
        need(exact(item["definition"], d), "InvalidSSA", "SSA definition site", at, d, item["definition"])
        need(exact(item["type"], typ), "TypeMismatch", "SSA definition type", at, typ, item["type"])
        typed(typ, at, meter)

    sig = fn["signature"]
    external = anchored_regions(sig)
    for p in sig["parameters"]:
        bind("p:" + p["id"], {"kind": "parameter", "name": p["id"]}, p["type"], field)
    for b, block in blocks.items():
        meter.spend(len(block["operations"]) + len(block["parameters"]))
        path = field + "/blocks/" + b
        need(NAME.fullmatch(b), "InvalidCFG", "Core0 BlockID", path)
        term = block.get("terminator")
        need(isinstance(term,dict), "BadTerminator", "exactly one terminal operation", path)
        for param in block["parameters"]:
            need(param in values, "InvalidSSA", "block parameter exists", path, param)
            name = values[param]["definition"].get("name", "")
            need(NAME.fullmatch(name) and param == value_id({"block": b, "param": name}),
                 "InvalidSSA", "parameter owned by block", path, None, param)
            bind(param, {"kind": "block", "block": b, "name": name}, values[param]["type"], path)
        for index, n in enumerate([*block["operations"], term]):
            meter.spend()
            oid, op = n["id"], n["opcode"]
            at = path + "/" + oid
            need(oid not in locations, "InvalidSSA", "unique operational node identity", at)
            locations[oid] = (b, index)
            desc = OPS.get(op)
            need(desc and type(n["version"]) is int and n["version"] == desc["version"],
                 "UnknownRequiredOp", "registered operational rule and version", at, None, op)
            terminal = index == len(block["operations"])
            need(terminal == desc["terminator"], "BadTerminator", "terminator in final position", at)
            origin = n["origin"]
            need(isinstance(origin,dict) and origin.get("sirNode") == origin.get("node") and
                 isinstance(origin.get("node"),str) and NAME.fullmatch(origin["node"]) and
                 oid == node_id(origin["node"]) and origin.get("block") == b and
                 [origin.get(k) for k in ("project","module","definition")] == fn["id"] and
                 origin.get("op") == op and type(origin.get("version")) is int and origin["version"] == n["version"] and
                 all(isinstance(origin.get(k),str) and DIGEST.fullmatch(origin[k]) for k in ("revision","root")),
                 "InvalidOrigin", "qualified operation origin/identity", at)
            need(len(desc["wire"]) == len(n["args"]), "InvalidSSA", "opcode argument layout", at)
            refs = list(argument_refs(desc["wire"], n["args"]))
            operands = n["operands"]
            need(len(refs) == len(operands), "InvalidSSA", "typed operand arity", at, len(refs), len(operands))
            vids = []
            for j,(ref, operand) in enumerate(zip(refs, operands)):
                meter.spend()
                vid = ref_id(ref, at)
                need(operand["value"] == vid and vid in values, "InvalidSSA", "resolved operand", at, vid, operand["value"])
                typ = values[vid]["type"]
                need(exact(operand["type"], typ), "TypeMismatch", "operand agrees with its defining value", at, typ, operand["type"])
                if vid.startswith("lit:"):
                    bind(vid, {"kind": "literal", "literal": ref}, TAGS[next(iter(ref))], at)
                vids.append(vid)
                sites[vid].append({"node": oid, "operand": j})
            need(n["dependencies"]["data"] == vids, "InvalidSSA", "ordered use dependencies", at)
            if terminal:
                need(n["type"] is None and n["result"] is None, "TypeMismatch", "terminator has no ordinary result", at)
            else:
                need(n["result"] == "v:" + origin["node"], "InvalidSSA", "single result in advertised slot", at)
                bind(n["result"], {"kind": "operation", "node": oid}, n["type"], at)
            if op.startswith(("u8.", "u32.")):
                expected = desc["result"]
                out = {"result": expected} if expected in FORMS else expected
                need([o["type"] for o in operands] == desc["inputs"] and n["type"] == out,
                     "TypeMismatch", "numeric rule fixes operand widths and result form", at)
            if op in ("return","return.unit"):
                typ = "Unit" if op == "return.unit" else operands[0]["type"]
                need(exact(typ, sig["result"]), "TypeMismatch", "returned value fits signature", at)
            if op == "condbr":
                need(operands[0]["type"] == "Bool", "TypeMismatch", "branch condition is Bool", at)
        for arm, spec in arms(term["opcode"], term["args"]):
            eid = "edge:" + term["origin"]["node"] + ":" + arm
            dest = spec["target"]
            need(dest in blocks, "BadTarget", "edge target block exists", path, None, dest)
            need(eid in edges and eid not in used_edges, "InvalidCFG", "unique edge for each arm", path, eid)
            edge = edges[eid]
            need((edge["from"],edge["to"],edge["arm"]) == (b,dest,arm),
                 "InvalidCFG", "edge corresponds to terminator arm", path, [b,dest,arm], edge)
            used_edges.add(eid)
            outgoing[b].append(eid)
            incoming[dest].append(eid)
            arguments = []
            tt = term["operands"][0]["type"] if term["operands"] else None
            typ = payload_type(term["opcode"], arm, tt)
            if typ is not None:
                vid = "payload:" + eid
                bind(vid, {"kind": "payload", "edge": eid, "node": term["id"]}, typ, path)
                arguments.append(vid)
            arguments.extend(ref_id(ref, path) for ref in spec["args"])
            params = blocks[dest]["parameters"]
            need(arguments == edge["arguments"] and len(params) == len(arguments),
                 "InvalidSSA", "ordered merge arguments incl. edge-specific payload", path, arguments, edge["arguments"])
            bindings = {}
            for i,(vid,param) in enumerate(zip(arguments,params)):
                meter.spend()
                need(vid in values and param in values, "InvalidSSA", "edge has a defined value and target parameter", path)
                given, wanted = values[vid]["type"], values[param]["type"]
                need(compatible_edge(given, wanted, external, bindings), "TypeMismatch", "typed merge argument", path, wanted, given)
                sites[vid].append({"edge": eid, "argument": i})
    need(set(values) == set(expected_defs), "InvalidSSA", "closed SSA definition table", field)
    need(set(edges) == used_edges, "InvalidCFG", "closed edge table", field)
    succ = {b: sorted({edges[e]["to"] for e in outgoing[b]}) for b in blocks}
    pred = {b: sorted({edges[e]["from"] for e in incoming[b]}) for b in blocks}
    order, back = dfs(entry, succ, meter.spend)
    parent = dominators(order, pred, meter.spend)
    start, end = dominator_intervals(parent, entry)
    backs = []
    for eid,e in edges.items():
        expected = (e["from"],e["to"]) in back
        need(e["backedge"] is expected, "InvalidCFG", "edge DFS backedge mark", field + "/edges/" + eid)
        if expected:
            backs.append(eid)
    need(fn["cfg"] == {"entry": entry, "predecessors": pred, "successors": succ,
                       "reversePostorder": order, "immediateDominator": parent,
                       "reachable": sorted(parent), "unreachable": sorted(set(blocks)-set(parent)),
                       "backedges": sorted(backs)}, "InvalidCFG", "independently reconstructed CFG", field + "/cfg")
    for b,block in blocks.items():
        path = field + "/blocks/" + b
        ins = sorted(incoming[b])
        need(block["incoming"] == ins and block["outgoing"] == outgoing[b], "InvalidCFG", "block incident edge lists", path)
        control = {"block": b, "incoming": [e for e in ins if edges[e]["from"] in parent]}
        for n in [*block["operations"],block["terminator"]]:
            meter.spend(1 + len(control["incoming"]))
            need(n["dependencies"]["control"] == control, "InvalidCFG", "control dependencies exclude unreachable predecessors", path)
    for vid, item in values.items():
        path = field + "/values/" + vid
        uses = sorted(sites[vid], key=use_key)
        need(exact(item["uses"], uses), "InvalidSSA", "exact SSA use sites", path)
        d = item["definition"]
        for use in uses:
            meter.spend()
            if "edge" in use:
                e = edges[use["edge"]]
                ub = e["from"]
                ui = len(blocks[ub]["operations"])
            else:
                ub,ui = locations[use["node"]]
            if d["kind"] == "payload":
                need(use.get("edge") == d["edge"] and use.get("argument") == 0,
                     "InvalidSSA", "payload available only on its defining edge", path)
            elif d["kind"] in ("operation", "block"):
                db,di = locations[d["node"]] if d["kind"] == "operation" else (d["block"], -1)
                if db == ub:
                    dominates = di < ui
                else:
                    dominates = ub not in parent or (db in parent and start[db] <= start[ub] < end[db])
                need(dominates, "InvalidSSA", "definition dominates every reachable use", path, d, use)


def anchored_regions(signature):
    out = set()
    for p in signature["parameters"]:
        t = p["type"]
        while isinstance(t,dict) and "ref" in t:
            out.add(t["region"])
            t = t["to"]
    return out


def compatible_edge(actual, expected, external, bindings):
    while isinstance(actual,dict) and "ref" in actual and isinstance(expected,dict) and "ref" in expected:
        r, s = actual["region"], expected["region"]
        if actual["ref"] != expected["ref"]:
            return False
        actual_name = r if r.startswith("@") and s not in external else s
        if bindings.setdefault(s,actual_name) != r:
            return False
        actual,expected = actual["to"],expected["to"]
    return exact(expected, actual)
