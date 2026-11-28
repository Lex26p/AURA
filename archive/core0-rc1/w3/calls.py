"""Conservative normal-return and internal-error summaries for qualified direct calls.

A finite acyclic reachable CFG returns provided its reachable callees do, and
its local operations have no opaque port or hard-stop behavior. A cycle merely
removes this termination certificate; it need not diverge on every input.
"""
from collections import deque

from .wire import Problem, same


def points(block):
    term = block.get("terminator")
    if not isinstance(term, dict):
        raise Problem("InvalidCFG", "call analysis requires a terminator", "/blocks/" + block["id"] + "/terminator")
    yield from block["operations"]
    yield term


def summarize(functions, *, operational, budget=100000):
    """Derive summaries from SIR facts or the submitted OIR graph, ignoring all callBoundary fields."""
    if type(budget) is not int or budget <= 0:
        raise Problem("ResourceLimit", "positive call analysis budget")

    def spend(amount=1):
        nonlocal budget
        budget -= amount
        if budget < 0:
            raise Problem("ResourceLimit", "call/termination analysis budget")

    opcode = "opcode" if operational else "op"
    local = {}
    callees = {}
    for fn in functions:
        spend()
        key = tuple(fn["id"])
        if key in local:
            raise Problem("InvalidOIR", "duplicate qualified function", "/functions", actual=list(key))
        blocks = {b["id"]: b for b in fn["blocks"]}
        neighbors = {name: set() for name in blocks}
        if operational:
            for edge in fn["edges"]:
                spend()
                if edge["from"] not in blocks or edge["to"] not in blocks:
                    raise Problem("InvalidCFG", "operational edge names an absent block", "/edges", actual=edge["id"])
                neighbors[edge["from"]].add(edge["to"])
        else:
            for name, targets in fn["flow"]["successors"].items():
                spend(1 + len(targets))
                neighbors[name].update(targets)

        entry = fn["entry"]
        if entry not in blocks:
            raise Problem("InvalidCFG", "missing entry for call analysis", "/entry")
        active = {entry}
        pending = [entry]
        edges = {}
        errors = set()
        uncertain = False
        targets = set()
        while pending:
            name = pending.pop()
            b = blocks[name]
            for n in points(b):
                spend(1 + len(n["errors"]))
                if n["memory"] is None:
                    continue
                op = n[opcode]
                errors.update(n["errors"])
                if n["halts"] or op.startswith("port."):
                    uncertain = True
                if op == "call":
                    targets.add(tuple(n["callee"]))
            # W2 certifies when a literal Bounds check has only one feasible
            # continuation. OIR independently supplies its actual edge targets.
            certificate = b["terminator"]["memory"] or {}
            edge_facts = certificate.get("edges", [])
            spend(1 + len(edge_facts))
            next_ids = {e["target"] for e in edge_facts} & neighbors[name]
            edges[name] = next_ids
            for target in next_ids:
                if target not in active:
                    active.add(target)
                    pending.append(target)

        # Kahn's algorithm over reachable *feasible* edges; this includes
        # arbitrary irreducible cycles, not only backedges on natural loops.
        degree = dict.fromkeys(active, 0)
        for ends in edges.values():
            for dest in ends:
                degree[dest] += 1
        queue = deque(b for b in active if degree[b] == 0)
        ordered = 0
        while queue:
            pred = queue.popleft()
            ordered += 1
            spend(1 + len(edges[pred]))
            for dest in edges[pred]:
                degree[dest] -= 1
                if degree[dest] == 0:
                    queue.append(dest)
        local[key] = (uncertain or ordered != len(active), errors)
        callees[key] = targets

    waiting = {key: len(ts) for key, ts in callees.items()}
    callers = {key: [] for key in local}
    for key, targets in callees.items():
        for target in targets:
            if target not in local:
                raise Problem("InvalidCallBoundary", "qualified call target is missing", "/functions",
                              actual=list(target))
            callers[target].append(key)
    ready = deque(key for key in local if not waiting[key])
    result = {}
    while ready:
        key = ready.popleft()
        uncertain, codes = local[key]
        for target in callees[key]:
            boundary = result[target]
            spend(1 + len(boundary["errors"]))
            uncertain |= boundary["mayNotReturn"]
            codes.update(boundary["errors"])
        result[key] = {"mayNotReturn": uncertain, "errors": sorted(codes)}
        for caller in callers[key]:
            waiting[caller] -= 1
            if waiting[caller] == 0:
                ready.append(caller)
    if len(result) != len(local):
        raise Problem("InvalidCallBoundary", "cycle in Core0's direct call graph", "/functions")
    return result


def decorate_calls(fn, summaries):
    for block in fn["blocks"]:
        for node in points(block):
            if node["opcode"] == "call":
                boundary = summaries[tuple(node["callee"])]
                node["callBoundary"] = {"mayNotReturn": boundary["mayNotReturn"], "errors": list(boundary["errors"])}


def check_calls(fn, summaries):
    for block in fn["blocks"]:
        for node in points(block):
            path = "/functions/" + "/".join(fn["id"]) + "/nodes/" + node["id"] + "/callBoundary"
            if node["opcode"] == "call":
                target = tuple(node["callee"])
                if target not in summaries:
                    raise Problem("InvalidCallBoundary", "missing qualified call target", path, actual=list(target))
                same(node.get("callBoundary"), summaries[target],
                     "qualified callee continuation and possible errors", path, "InvalidCallBoundary")
            elif "callBoundary" in node:
                raise Problem("InvalidCallBoundary", "only a call can carry a callee boundary", path)

