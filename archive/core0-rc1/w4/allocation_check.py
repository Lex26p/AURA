"""Validate a submitted machine allocation against OIR without invoking its allocator."""
from collections import defaultdict, deque
from itertools import combinations

from w1.wire import cj1
from w3.wire import Problem
from .layout import ARGUMENTS, COLORS, FRAME_LIMIT, indirect, layout


def require(ok, code, rule, field, expected=None, actual=None):
    if not ok:
        raise Problem(code, rule, field, expected, actual)


def equal(actual, expected, code, rule, field):
    if cj1.wire(actual) != cj1.wire(expected):
        raise Problem(code, rule, field, expected, actual)


def abi_expectation(sig, oir):
    hidden = indirect(sig["result"], oir)
    registers = iter(ARGUMENTS[int(hidden):])
    stack = 0
    args = []
    for p in sig["parameters"]:
        v = {"id":p["id"]}
        if p["type"] == "Unit":
            v["kind"] = "unit"
        else:
            r = next(registers, None)
            if r is None:
                v.update(kind="stack", offset=16 + stack)
                stack += 8
            else:
                v.update(kind="register", reg=r)
        args.append(v)
    return {"arguments":args, "result":"hidden" if hidden else "unit" if sig["result"] == "Unit" else "direct",
            "stackBytes":stack}


def restore_liveness(fn, spend):
    """Propagate individual value needs backwards, then scan each block forward."""
    rows = {v["id"]: v for v in fn["values"]}
    tracked = {v for v, row in rows.items() if row["definition"]["kind"] != "literal" and row["type"] != "Unit"}
    block_ids = [b["id"] for b in fn["blocks"]]
    starts = {b:{} for b in block_ids}
    ends = {b:{} for b in block_ids}
    first_uses = {b:set() for b in block_ids}
    defs = {b:set() for b in block_ids}
    edge_uses = {b:set() for b in block_ids}
    preds = {b:set() for b in block_ids}
    payloads = {b:set() for b in block_ids}

    for b in fn["blocks"]:
        bid = b["id"]
        defs[bid].update(v for v in b["parameters"] if v in tracked)
        starts[bid].update((v,-1) for v in defs[bid])
        for i, op in enumerate([*b["operations"], b["terminator"]]):
            for a in op["operands"]:
                v = a["value"]
                if v not in tracked:
                    continue
                if v not in defs[bid]:
                    first_uses[bid].add(v)
                ends[bid][v] = i
            v = op["result"]
            if v in tracked:
                defs[bid].add(v)
                starts[bid][v] = i
    for edge in fn["edges"]:
        src = edge["from"]
        preds[edge["to"]].add(src)
        for v in edge["arguments"]:
            if v not in tracked:
                continue
            if rows[v]["definition"]["kind"] == "payload":
                payloads[src].add(v)
            else:
                edge_uses[src].add(v)

    incoming = {b: first_uses[b] | (edge_uses[b] - defs[b]) for b in block_ids}
    outgoing = {b: set(edge_uses[b]) for b in block_ids}
    work = deque((b, v) for b in block_ids for v in incoming[b])
    while work:
        b, v = work.popleft()
        for pred in preds[b]:
            spend()
            outgoing[pred].add(v)
            if v not in defs[pred] and v not in incoming[pred]:
                incoming[pred].add(v)
                work.append((pred, v))

    fn_params = {v for v in tracked if rows[v]["definition"]["kind"] == "parameter"}
    graph = {v:set() for v in tracked}
    across = {}
    ranges = {v:[] for v in rows}

    def conflict(v, other):
        if v != other:
            graph[v].add(other)
            graph[other].add(v)

    for b in fn["blocks"]:
        bid = b["id"]
        seq = [*b["operations"], b["terminator"]]
        n = len(seq)
        start, end = starts[bid], ends[bid]
        for v in incoming[bid]:
            start.setdefault(v, 0)
        for v in outgoing[bid]:
            end[v] = n
        for v in payloads[bid]:
            start[v] = n-1
        boundary_defs = set(b["parameters"]) & tracked
        if bid == fn["entry"]:
            boundary_defs |= fn_params
        for v in boundary_defs:
            start[v] = -1
        for v, begin in start.items():
            end.setdefault(v, begin)
        boundary = incoming[bid] | boundary_defs
        spend(len(boundary) * (len(boundary)-1) // 2)
        for v, other in combinations(boundary, 2):
            conflict(v, other)
        # Index liveness events once, so long sequences of disjoint temporaries
        # are linear. A definition may reuse a last-use operand at its instruction.
        add = defaultdict(list)
        remove = defaultdict(list)
        live = set()
        for v, begin in start.items():
            finish = end[v]
            ranges[v].append([bid,begin,min(n-1,finish)])
            if finish > begin:
                add[max(0,begin)].append(v)
                remove[finish].append(v)
        for i, op in enumerate(seq):
            live.update(add.get(i, ()))
            live.difference_update(remove.get(i, ()))
            outputs = {op["result"]} & tracked
            if i == n-1:
                outputs |= payloads[bid]
            spend(1 + len(outputs) * (len(live) + len(op["operands"])))
            for v in outputs:
                for other in live:
                    conflict(v, other)
                if v in payloads[bid]:
                    for a in op["operands"]:
                        if a["value"] in tracked:
                            conflict(v, a["value"])
            if op["opcode"] == "call":
                across[op["id"]] = sorted(live - outputs)
    return ({b:{"in":sorted(incoming[b]),"out":sorted(outgoing[b])} for b in block_ids},
            {v:sorted(neighbors) for v,neighbors in graph.items()}, across, ranges)


def check_plan(fn, oir, plan, *, budget=2_000_000):
    """Certify constraints, allowing any valid coloring and deconflicted layout."""
    base = "/functions/" + "/".join(fn["id"]) + "/plan"
    def spend(amount=1):
        nonlocal budget
        budget -= amount
        if budget < 0:
            raise Problem("ResourceLimit", "allocation verification work limit", base)
    required = {"values","valueInfo","liveness","acrossCalls","interference","slots","objects","edgeTemps","saved",
                "hiddenResult","incomingPointers","ioTemp","outgoingBytes","frameBytes","abi"}
    require(set(plan) == required, "InvalidAllocation", "closed machine allocation", base)
    fn_abi = abi_expectation(fn["signature"], oir)
    equal(plan["abi"], fn_abi, "InvalidABI", "physical parameter positions and return convention", base+"/abi")
    live, conflicts, across, ranges = restore_liveness(fn,spend)
    equal(plan["liveness"], live, "InvalidAllocation", "least fixed point of uses over CFG", base+"/liveness")
    equal(plan["acrossCalls"], across, "InvalidAllocation", "live values spanning each call", base+"/acrossCalls")
    equal(plan["interference"], conflicts, "InvalidAllocation", "simultaneous values and interfering writes", base+"/interference")
    rows = {v["id"]:v for v in fn["values"]}
    homes = plan["values"]
    require(set(homes) == set(rows) == set(plan["valueInfo"]), "InvalidAllocation", "all machine values bound", base+"/values")
    slots = plan["slots"]
    required_slots = set()
    used_regs = set()
    frame = plan["frameBytes"]
    outgoing = plan["outgoingBytes"]
    require(type(frame) is int and 0 <= frame <= FRAME_LIMIT and frame % 16 == 0, "InvalidFrame",
            "16-byte aligned frame in target bounds", base+"/frameBytes", FRAME_LIMIT, frame)
    functions = {tuple(f["id"]):f for f in oir["functions"]}
    out_required = 0
    owners = set()
    objects = {}
    has_emit = False
    for b in fn["blocks"]:
        for n in [*b["operations"], b["terminator"]]:
            op = n["opcode"]
            if op == "stack.place":
                objects[n["result"]] = layout(n["type"]["place"],oir)
            elif op == "call":
                target = functions[tuple(n["callee"])]
                out_required = max(out_required, abi_expectation(target["signature"],oir)["stackBytes"])
            elif op == "port.emit034":
                has_emit = True
            if op in {"borrow.read","borrow.write","ref.load","ref.store","record.field","array.read","array.write","port.write"}:
                a = n["operands"][0]
                t = a["type"]
                if not isinstance(t,dict) or ("ref" not in t and "place" not in t):
                    owners.add(a["value"])
    equal(outgoing, out_required, "InvalidABI", "maximum outgoing overflow argument area", base+"/outgoingBytes")
    require(outgoing <= frame, "InvalidFrame", "frame includes outgoing area", base+"/frameBytes")
    intervals = []
    for slot,s in slots.items():
        p = base+"/slots/"+slot
        require(set(s) == {"size","align","offset","kind"}, "InvalidStackSlot", "closed StackSlot", p)
        size,align,offset = s["size"],s["align"],s["offset"]
        require(all(type(i) is int for i in (size,align,offset)) and 0 < size <= offset <= frame-outgoing and
                align in (1,2,4,8,16) and offset%align == 0,
                "InvalidStackSlot", "positive aligned private slot above outgoing area", p, actual=s)
        intervals.append((offset-size,offset,slot))
    intervals.sort()
    for left,right in zip(intervals,intervals[1:]):
        require(left[1] <= right[0], "InvalidStackSlot", "machine stack slots are disjoint", base+"/slots", left,right)

    def use_slot(slot, kind, size, align, allow_shared=False):
        path = base+"/slots/"+str(slot)
        require(slot in slots and (allow_shared or slot not in required_slots),
                "InvalidStackSlot", "owned slot with unique storage", path)
        s = slots[slot]
        require(s["kind"] == kind and s["size"] >= max(1,size) and s["align"] >= align,
                "InvalidStackSlot", "slot is large/aligned enough for its typed role",path,
                [kind,max(1,size),align],s)
        required_slots.add(slot)

    for v,row in rows.items():
        h = homes[v]
        t = row["type"]
        size,align = layout(t,oir)
        path = base+"/values/"+v
        is_address = isinstance(t,dict) and ("ref" in t or "place" in t)
        info = {"type":t, "bits":8*size, "definition":row["definition"], "ranges":ranges[v],
                "representation":"address" if is_address else "object" if indirect(t,oir) else "unsigned"}
        equal(plan["valueInfo"][v],info,"InvalidAllocation","value type, origin and live segments",base+"/valueInfo/"+v)
        if row["definition"]["kind"] == "literal":
            equal(h, {"kind":"literal","value":row["definition"]["literal"]}, "InvalidAllocation","rematerialized literal",path)
        elif h.get("kind") == "stack":
            expected_kind = "owner" if v in owners else "value" if indirect(t,oir) else "spill"
            require(set(h) == {"kind","slot"}, "InvalidStackSlot","typed stack home",path)
            use_slot(h["slot"], expected_kind, size, align)
        elif t == "Unit" and v not in owners:
            equal(h,{"kind":"unit"},"InvalidAllocation","zero-payload Unit",path)
        else:
            require(v not in owners and not indirect(t,oir),"InvalidAllocation","addressable value needs stable home",path)
            require(set(h)=={"kind","reg"} and h["kind"]=="reg" and h["reg"] in COLORS,
                    "InvalidRegister","persistent GPR belongs to allocation class",path,list(COLORS),h)
            used_regs.add(h["reg"])
    for v,others in conflicts.items():
        if homes[v]["kind"] == "reg":
            for other in others:
                require(homes[other].get("reg") != homes[v]["reg"],"InvalidAllocation",
                        "interfering values cannot occupy the same physical register",base+"/values/"+v,
                        [v,other],homes[v]["reg"])
    require(set(plan["objects"]) == set(objects),"InvalidFrame","one backing per stack.place",base+"/objects")
    for vid,(sz,al) in objects.items():
        use_slot(plan["objects"][vid],"storage",sz,al)
    require(set(plan["saved"]) == used_regs,"InvalidABI","each used callee-saved register has a save slot",base+"/saved")
    for slot in plan["saved"].values():
        use_slot(slot,"callee-save",8,8)
    signature = fn["signature"]
    indirect_params = {p["id"] for p in signature["parameters"] if indirect(p["type"],oir)}
    require(set(plan["incomingPointers"]) == indirect_params,"InvalidABI","owned aggregate pointer captures",base+"/incomingPointers")
    for slot in plan["incomingPointers"].values():
        use_slot(slot,"incoming-pointer",8,8)
    for needed,slot,kind,size,align in ((fn_abi["result"]=="hidden",plan["hiddenResult"],"result-pointer",8,8),
                                        (has_emit,plan["ioTemp"],"port",2,2)):
        if needed:
            use_slot(slot,kind,size,align)
        else:
            require(slot is None,"InvalidFrame","unused frame role is absent",base,actual=slot)
    require(set(plan["edgeTemps"]) == {e["id"] for e in fn["edges"]},"InvalidFrame","parallel copies covered",base+"/edgeTemps")
    for e in fn["edges"]:
        staging = plan["edgeTemps"][e["id"]]
        require(len(staging) == len(e["arguments"]),"InvalidFrame","one staging location per argument",base+"/edgeTemps/"+e["id"])
        distinct = set()
        for v,slot in zip(e["arguments"],staging,strict=True):
            t = rows[v]["type"]
            if t == "Unit":
                require(slot is None,"InvalidStackSlot","Unit edge argument has no payload",base+"/edgeTemps")
                continue
            require(slot not in distinct,"InvalidStackSlot","simultaneous parallel-copy arguments may not alias",base+"/edgeTemps")
            distinct.add(slot)
            use_slot(slot,"edge",*layout(t,oir),allow_shared=True)
    equal(sorted(required_slots),sorted(slots),"InvalidStackSlot","no unclassified machine slots",base+"/slots")
