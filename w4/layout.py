"""Core0 AMD64 calling convention, physical layout and register coloring."""
from collections import deque
from itertools import combinations

from w1.wire import FORMS, cj1
from w3.wire import Problem

TARGET = cj1.data("platform/linux-x64.json")
ARGUMENTS = tuple(r.lower() for r in TARGET["args"])
COLORS = ("rbx", "r12", "r13", "r14", "r15")
FRAME_LIMIT = TARGET["limits"]["maxFrameBytes"]
PATH_LIMIT = TARGET["limits"]["maxStackPathBytes"]
ADDRESS_OPS = {"ref.load", "ref.store", "borrow.read", "borrow.write", "array.read", "array.write",
               "record.field", "port.write"}


def align_up(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def declaration(t, oir):
    q = t["nominal"]
    key = [q["project"], q["module"], q["def"]]
    for row in oir["types"]:
        if row["key"] == key:
            return row
    raise Problem("TypeMismatch", "unresolved nominal declaration in machine layout", "/types", actual=key)


def layout(t, oir):
    count = 1
    while isinstance(t, dict) and "array" in t:
        count *= t["array"]
        t = t["element"]
    if isinstance(t, str):
        entry = TARGET["scalar"][t]
        size, align = entry["size"], entry["align"]
    elif "place" in t or "ref" in t:
        size, align = 8, 8
    elif "result" in t:
        special = FORMS[t["result"]]["codec"] == "eax.u8-overflow/1"
        size, align = (4 if special else 8), 4
    else:
        row = declaration(t, oir)
        size, align = row["size"], row["align"]
    if count * size > TARGET["limits"]["maxObjectBytes"]:
        raise Problem("LayoutLimit", "machine object exceeds Core0 size limit", "/types")
    return count * size, align


def field_layout(t, name, oir):
    while "place" in t or "ref" in t:
        t = t["place"] if "place" in t else t["to"]
    row = declaration(t, oir)
    offset = 0
    for field in row["fields"]:
        size, alignment = layout(field["type"], oir)
        offset = align_up(offset, alignment)
        if field["id"] == name:
            return offset, field["type"]
        offset += size
    raise Problem("BadField", "machine field offset requires a declared field", "/types", actual=name)


def indirect(t, oir):
    if not isinstance(t, dict):
        return False
    if "nominal" in t:
        return declaration(t, oir)["kind"] == "record"
    return "array" in t or ("result" in t and FORMS[t["result"]]["codec"] == "out8/1")


def abi(signature, oir):
    hidden = indirect(signature["result"], oir)
    next_slot = int(hidden)
    args = []
    for p in signature["parameters"]:
        arg = {"id": p["id"]}
        if p["type"] == "Unit":
            arg["kind"] = "unit"
        else:
            if next_slot < len(ARGUMENTS):
                arg.update(kind="register", reg=ARGUMENTS[next_slot])
            else:
                arg.update(kind="stack", offset=16 + (next_slot - len(ARGUMENTS)) * 8)
            next_slot += 1
        args.append(arg)
    result = "hidden" if hidden else "unit" if signature["result"] == "Unit" else "direct"
    return {"arguments": args, "result": result, "stackBytes": 8 * max(next_slot - len(ARGUMENTS), 0)}


class Meter:
    def __init__(self, budget):
        self.remaining = budget

    def spend(self, work=1):
        self.remaining -= work
        if self.remaining < 0:
            raise Problem("ResourceLimit", "register interference and frame planning work limit", "/allocation")


def points(block):
    yield from block["operations"]
    yield block["terminator"]


def analyze(fn, meter):
    values = {v["id"]: v for v in fn["values"]}
    live_ids = {k for k, v in values.items() if v["definition"]["kind"] != "literal" and v["type"] != "Unit"}
    blocks = {b["id"]: b for b in fn["blocks"]}
    predecessors = {b: set() for b in blocks}
    successors = {b: set() for b in blocks}
    edge_args = {b: set() for b in blocks}
    payloads = {b: set() for b in blocks}
    for e in fn["edges"]:
        src, dest = e["from"], e["to"]
        successors[src].add(dest)
        predecessors[dest].add(src)
        for v in e["arguments"]:
            if v not in live_ids:
                continue
            if values[v]["definition"]["kind"] == "payload":
                payloads[src].add(v)
            else:
                edge_args[src].add(v)
    uses = {}
    kills = {}
    for bid, block in blocks.items():
        found = set(block["parameters"]) & live_ids
        up = set()
        for n in points(block):
            up.update(o["value"] for o in n["operands"] if o["value"] in live_ids and o["value"] not in found)
            if n["result"] in live_ids:
                found.add(n["result"])
        uses[bid] = up
        kills[bid] = found
    entry = {b: set() for b in blocks}
    exit_ = {b: set() for b in blocks}
    queue = deque(reversed(blocks))
    queued = set(queue)
    while queue:
        b = queue.popleft()
        queued.remove(b)
        out = set(edge_args[b])
        for neighbor in successors[b]:
            meter.spend(1 + len(entry[neighbor]))
            out.update(entry[neighbor])
        incoming = uses[b] | (out - kills[b])
        exit_[b] = out
        if incoming != entry[b]:
            entry[b] = incoming
            for pred in sorted(predecessors[b]):
                if pred not in queued:
                    queue.append(pred)
                    queued.add(pred)

    graph = {v: set() for v in live_ids}
    calls = {}
    ranges = {v: [] for v in live_ids}

    def conflict(a, b):
        if a != b:
            graph[a].add(b)
            graph[b].add(a)

    for bid, block in blocks.items():
        live = set(exit_[bid])
        seq = list(points(block))
        bounds = {}
        for index in reversed(range(len(seq))):
            n = seq[index]
            inputs = {o["value"] for o in n["operands"] if o["value"] in live_ids}
            outputs = {n["result"]} & live_ids
            if index == len(seq)-1:
                outputs |= payloads[bid]
            meter.spend(1 + len(live) + len(outputs) * (len(live) + len(inputs)))
            if n["opcode"] == "call":
                calls[n["id"]] = sorted(live - outputs)
            for v in outputs:
                for other in live:
                    conflict(v, other)
                # Edge payload extraction may precede staging other edge arguments.
                if v in payloads[bid]:
                    for other in inputs:
                        conflict(v, other)
            for v in inputs | outputs | live:
                span = bounds.setdefault(v, [index,index])
                span[0] = index
            live.difference_update(outputs)
            live.update(inputs)
        # The prologue and each edge install every parameter, even dead ones.
        # Parallel definitions must not clobber a live-through value or each other.
        defs = set(block["parameters"]) & live_ids
        if bid == fn["entry"]:
            defs.update(v for v in live_ids if values[v]["definition"]["kind"] == "parameter")
        meter.spend((len(live) + len(defs)) * len(defs))
        for v in defs:
            for other in live | defs:
                conflict(v, other)
            bounds.setdefault(v, [-1,-1])[0] = -1
        # Mark independently live-in values from paths outside this block as a clique.
        # This also makes arbitrary unreachable subgraphs conservative.
        meter.spend(len(live) * (len(live)-1) // 2)
        for a, b in combinations(live, 2):
            conflict(a, b)
        for v, (lo, hi) in bounds.items():
            ranges[v].append([bid, lo, hi])
    facts = {b: {"in": sorted(entry[b]), "out": sorted(exit_[b])} for b in blocks}
    return graph, facts, calls, ranges


def place_owners(fn):
    owners = set()
    for b in fn["blocks"]:
        for n in points(b):
            if n["opcode"] in ADDRESS_OPS:
                operand = n["operands"][0]
                typ = operand["type"]
                if not isinstance(typ, dict) or not ("ref" in typ or "place" in typ):
                    owners.add(operand["value"])
    return owners


def allocate(fn, oir, *, budget=2_000_000):
    meter = Meter(budget)
    graph, liveness, calls, ranges = analyze(fn, meter)
    owners = place_owners(fn)
    values = {v["id"]: v for v in fn["values"]}
    homes = {}
    candidates = set()
    slots = {}
    cursor = 0

    def reserve(slot, kind, size, alignment):
        nonlocal cursor
        size = max(1, size)
        cursor = align_up(cursor + size, alignment)
        if cursor > FRAME_LIMIT:
            raise Problem("LayoutLimit", "physical locals and spills exceed machine frame profile", "/frameBytes",
                          FRAME_LIMIT, cursor)
        slots[slot] = {"kind": kind, "offset": cursor, "size": size, "align": alignment}
        return slot

    def stack_home(vid, kind):
        size, align = layout(values[vid]["type"], oir)
        slot = reserve("home:" + vid, kind, size, align)
        homes[vid] = {"kind":"stack", "slot":slot}

    for v, row in values.items():
        t = row["type"]
        if row["definition"]["kind"] == "literal":
            homes[v] = {"kind":"literal", "value":row["definition"]["literal"]}
        elif v in owners or indirect(t, oir):
            stack_home(v, "owner" if v in owners else "value")
        elif t == "Unit":
            homes[v] = {"kind":"unit"}
        else:
            candidates.add(v)
    # Stable degree-first greedy coloring of the CFG interference graph. No
    # caller-clobbered registers are persistent homes in this bootstrap profile.
    for v in sorted(candidates, key=lambda k: (-len(graph[k] & candidates), k)):
        used = {homes[n]["reg"] for n in graph[v] if n in homes and homes[n]["kind"] == "reg"}
        color = next((r for r in COLORS if r not in used), None)
        if color is None:
            stack_home(v, "spill")
        else:
            homes[v] = {"kind":"reg", "reg":color}
    objects = {}
    temps = {}
    pointers = {}
    io_temp = None
    by_key = {tuple(f["id"]): f for f in oir["functions"]}
    outgoing = 0
    for b in fn["blocks"]:
        for n in points(b):
            if n["opcode"] == "stack.place":
                objects[n["result"]] = reserve("storage:"+n["result"], "storage", *layout(n["type"]["place"],oir))
            elif n["opcode"] == "port.emit034" and io_temp is None:
                io_temp = reserve("io:emit034", "port", 2, 2)
            elif n["opcode"] == "call":
                target = by_key[tuple(n["callee"])]
                outgoing = max(outgoing, abi(target["signature"], oir)["stackBytes"])
    # Staging slots are shared by edges, but values staged on one edge never alias.
    requirements = {}
    for e in fn["edges"]:
        row = []
        for i, arg in enumerate(e["arguments"]):
            t = values[arg]["type"]
            if t == "Unit":
                row.append(None)
                continue
            size, align = layout(t,oir)
            prev = requirements.get(i, (0,1))
            requirements[i] = (max(prev[0], size), max(prev[1], align))
            row.append("edge:"+str(i))
        temps[e["id"]] = row
    for i, extent in sorted(requirements.items()):
        reserve("edge:"+str(i), "edge", *extent)
    for p in fn["signature"]["parameters"]:
        if indirect(p["type"], oir):
            pointers[p["id"]] = reserve("incoming:"+p["id"], "incoming-pointer", 8, 8)
    calling = abi(fn["signature"], oir)
    hidden = reserve("result:pointer", "result-pointer", 8, 8) if calling["result"] == "hidden" else None
    saved = {r:reserve("save:"+r, "callee-save", 8, 8) for r in COLORS
             if any(home.get("reg") == r for home in homes.values())}
    frame = align_up(cursor + outgoing, 16)
    if frame > FRAME_LIMIT:
        raise Problem("LayoutLimit", "physical frame including outgoing stack arguments", "/frameBytes", FRAME_LIMIT, frame)
    info = {}
    for v, row in values.items():
        typ = row["type"]
        info[v] = {"type":typ, "bits":layout(typ, oir)[0]*8, "definition":row["definition"],
                   "ranges":ranges.get(v, []), "representation":"address" if isinstance(typ, dict) and
                   ("ref" in typ or "place" in typ) else "object" if indirect(typ, oir) else "unsigned"}
    return {"values":homes, "valueInfo":info, "liveness":liveness, "acrossCalls":calls,
            "interference":{v:sorted(neighbors) for v,neighbors in sorted(graph.items())}, "slots":slots,
            "objects":objects, "edgeTemps":temps, "saved":saved, "hiddenResult":hidden, "incomingPointers":pointers,
            "ioTemp":io_temp, "outgoingBytes":outgoing, "frameBytes":frame, "abi":calling}


def check_stack_paths(oir, plans):
    """Bound real stack consumption, including the saved RBP and return PC per call."""
    if not isinstance(plans, dict):
        plans = {tuple(fn["id"]): plan for fn,plan in zip(oir["functions"], plans, strict=True)}
    deps = {tuple(f["id"]): {tuple(k) for k in f["effects"]["callees"]} for f in oir["functions"]}
    waiting = {k:len(v) for k,v in deps.items()}
    parents = {k:[] for k in deps}
    for caller, targets in deps.items():
        for target in targets:
            parents[target].append(caller)
    ready = deque(k for k in waiting if not waiting[k])
    result = {}
    while ready:
        k = ready.popleft()
        size = plans[k]["frameBytes"] + 16 + max((result[t] for t in deps[k]), default=0)
        if size > PATH_LIMIT:
            raise Problem("LayoutLimit", "machine stack path includes return PC, saved RBP and outgoing area",
                          "/functions/"+"/".join(k)+"/stackPathBytes", PATH_LIMIT, size)
        result[k] = size
        for caller in parents[k]:
            waiting[caller] -= 1
            if not waiting[caller]:
                ready.append(caller)
    if len(result) != len(deps):
        raise Problem("InvalidABI", "cyclic physical call stack in Core0", "/functions")
    return result
