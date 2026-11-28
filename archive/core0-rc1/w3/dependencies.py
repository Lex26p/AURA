"""Path-relative ordering for Core0. W2 owns the meaning of memory certificates.

A path edge names an earlier dynamic occurrence, not an unconditional barrier
between two static blocks. The builder propagates occurrences forward. The
checker instead queries predecessors backwards. Neither re-runs the W2 loan
analyzer. Only the conflict rules and the interpretation of certificates are
shared between the two directions.
"""
from collections import deque
from dataclasses import dataclass

from .wire import Problem


GROUPS = ("memory", "error", "effect", "publication")
CODES = dict(zip(GROUPS, ("InvalidMemoryDependency", "InvalidErrorDependency",
                          "InvalidEffectDependency", "InvalidPublicationDependency")))
READ_ONLY = {"read", "use", "right-use", "borrow-read", "lend-read"}
ENTRY = "$entry"


class Meter:
    def __init__(self, budget):
        self.limit = budget
        self.remaining = budget if type(budget) is int else None

    def spend(self, amount=1):
        if self.remaining is None:
            self.limit.spend(amount)
            return
        self.remaining -= amount
        if self.remaining < 0:
            raise Problem("ResourceLimit", "operational dependency analysis budget")


@dataclass(frozen=True, order=True)
class Access:
    """Half-open logical leaf range from W2. Empty bounds mean the whole root."""
    region: str
    root: str
    lo: str
    hi: str
    mode: str
    when: str

    def wire(self):
        return {"region": self.region, "root": self.root, "mode": self.mode,
                "range": [self.lo, self.hi] if self.lo else None, "when": self.when}

    def overlaps(self, other):
        if self.region != other.region:
            return False
        if self.root != other.root:
            # A region upper bound or an indirect foreign Ref may alias any
            # permitted storage in that region. Private roots are distinct.
            return not self.region.startswith("@")
        if not self.lo or not other.lo:
            return True
        return int(self.lo) < int(other.hi) and int(other.lo) < int(self.hi)


def value_key(value):
    if not isinstance(value, dict):
        return None
    if "block" in value:
        return "block:" + value["block"] + "/" + value["param"]
    if "node" in value:
        return "node:" + value["node"]
    if "param" in value:
        return "param:" + value["param"]
    return None


def source_values(value):
    # Core0 args also contain target/type records. Only value references carry
    # exactly these key sets; a block parameter reference is not a target.
    pending = [value]
    while pending:
        part = pending.pop()
        if isinstance(part, list):
            pending.extend(reversed(part))
        elif isinstance(part, dict):
            if set(part) in ({"param"}, {"block", "param"}, {"node", "slot"}):
                yield part
            else:
                pending.extend(reversed(part.values()))


def node_field(fn, node, group):
    return "/functions/" + "/".join(fn["id"]) + "/nodes/" + node["id"] + "/" + group


def base_region(root):
    return "@" + root.removeprefix("node:")


def interval(place):
    span = place.get("range")
    if span is None:
        return "", ""
    if (type(span) is not list or len(span) != 2 or
            any(type(i) is not str or not i.isascii() or not i.isdecimal() or len(i) > 1234 for i in span)
            or int(span[0]) >= int(span[1])):
        raise Problem("InvalidMemoryDependency", "malformed W2 logical range")
    return tuple(span)


def nodes(block):
    yield from block["operations"]
    yield block["terminator"]


class Facts:
    """Access footprint and observations for one operation, before graph ordering."""
    def __init__(self, fn, node, meter):
        self.id = node["id"]
        self.op = node["opcode"]
        self.access = set()
        self.writers = set()
        boundary = node.get("callBoundary", {})
        self.errors = bool(node["errors"] or boundary.get("errors"))
        self.halts = bool(node["halts"])
        self.may_not_return = self.op.startswith("port.") or (self.op == "call" and boundary.get("mayNotReturn", True))
        self.ports = {e["port"] for e in node["effects"] if e["kind"] == "Emit"}
        self.publish = self.op in ("return", "return.unit", "result.propagate")
        self.live = node["memory"] is not None
        if not self.live:
            return
        cert = node["memory"]
        states = fn["memory"]["states"]
        before = [states[k] for k in cert["before"]]
        after = [states[k] for k in cert["after"]]
        meter.spend(len(before) + len(after))
        name = node["origin"]["node"]
        guard = "Ok" if self.op in ("array.read", "array.write") else "always"

        def add(place, mode, when="always"):
            if place and "invalid" not in place:
                lo, hi = interval(place)
                self.access.add(Access(place["region"], place["root"], lo, hi, mode, when))

        def locations(value, snapshots):
            root = value_key(value)
            if root is None:
                return
            meter.spend(len(snapshots))
            for state in snapshots:
                yield state["rights"].get(root, {"root": root, "region": base_region(root)})

        def access_value(value, snapshots, mode, when="always"):
            for place in locations(value, snapshots):
                add(place, mode, when)

        args = node["args"]
        first = args[0] if args else None
        # Consuming an SSA scalar is a use of its owner's right. This has no
        # memory ordering with another ordinary use, but cannot cross Move.
        for val in source_values(args):
            root = value_key(val)
            for state in before:
                meter.spend()
                right = state["rights"].get(root)
                if right is None:
                    add({"root": root, "region": base_region(root)}, "use")
                else:
                    # Mentioning a Ref or place is not a read of its contents;
                    # e.g. a failed bounds check must not acquire a read edge.
                    add(right, "right-use")
        for witness in cert["reads"]:
            add(witness["place"], "read", guard)
            meter.spend(1 + len(witness["reachingWrites"]))
            self.writers.update(("op:" + w, witness["place"]["region"]) for w in witness["reachingWrites"])

        if self.op in ("borrow.read", "borrow.write", "borrow.end", "move"):
            mode = {"borrow.read": "borrow-read", "borrow.write": "borrow-write",
                    "borrow.end": "release", "move": "move"}[self.op]
            access_value(first, before, mode)
        if self.op == "stack.place":
            access_value({"node": name}, after, "allocate")
        if self.op == "ref.store":
            access_value(first, before, "write")
            if isinstance(node["operands"][1]["type"], dict) and node["operands"][1]["type"].get("ref") == "write":
                access_value(args[1], before, "move")
        if self.op == "call":
            # A synchronous call holds the passed capabilities until it
            # returns. An exclusive argument also orders local private calls.
            for arg, operand in zip(args[2], node["operands"], strict=True):
                typ = operand["type"]
                if isinstance(typ, dict) and "ref" in typ:
                    access_value(arg, before, "lend-" + typ["ref"])
        if self.op in ("call", "array.write"):
            # W2 indexes actual possible writes even when the public projection
            # hides a private callee region. Err(Bounds) never performs a write.
            for state in after:
                for root, sites in state["reachingWrites"].items():
                    meter.spend(1 + len(sites))
                    if name not in sites or root.startswith("region:"):
                        continue
                    for place in self._places_for_root(root, state, before, meter):
                        add(place, "write", guard)
        for e in node["effects"]:
            if e["kind"] in ("Read", "Write"):
                mode, reg = e["kind"].lower(), e["region"]
                if not any(x.mode == mode and x.region == reg for x in self.access):
                    # Upper effect with no narrower footprint in the W2 proof.
                    add({"region": reg, "root": "*"}, mode, guard)
        for exit_case in cert["exits"]:
            for loan in exit_case.get("closed", ()):
                for state in before:
                    meter.spend(1 + len(state["loans"]))
                    for item in state["loans"]:
                        if item["id"] == loan:
                            add(item["right"], "release-on-exit",
                                "error-return" if exit_case["kind"] == "errorReturn" else "always")

    @staticmethod
    def _places_for_root(root, after, before, meter):
        for state in [after, *before]:
            for place in state["rights"].values():
                meter.spend()
                if place.get("root") == root:
                    # W2's writer set is per root, so an alias in this list
                    # cannot prove the write is restricted to its subrange.
                    yield {"region": place["region"], "root": root}
                    return
        yield {"region": base_region(root), "root": root}

    def view(self):
        return [a.wire() for a in sorted(self.access)]

    def foreign(self, mode, arm):
        return any(a.mode == mode and not a.region.startswith("@") and active(a, arm) for a in self.access)


def active(access, arm):
    return arm == "*" or access.when in ("always", arm)


def feasible_edges(block, fn):
    term = block["terminator"]
    cert = term["memory"]
    if cert is None:
        return []
    destinations = {e["target"] for e in cert.get("edges", ())}
    # Identical success/failure destinations need an explicit arm test.
    possible = None
    if term["opcode"] in ("array.read", "array.write"):
        typ = term["operands"][0]["type"]
        if "ref" in typ:
            typ = typ["to"]
        elif "place" in typ:
            typ = typ["place"]
        known = term["args"][1].get("u32")
        if known is not None:
            possible = "Ok" if known < typ["array"] else "Bounds"
        elif typ["array"] == 0:
            possible = "Bounds"
    return [(e["to"], e["arm"]) for e in fn
            if e["to"] in destinations and (possible is None or e["arm"] == possible)]


def conflicts(previous, current):
    if not previous.overlaps(current):
        return None
    left, right = previous.mode, current.mode
    if left in READ_ONLY and right in READ_ONLY:
        return None
    if "right-use" in (left, right):
        other = right if left == "right-use" else left
        if other not in {"allocate", "move", "release", "release-on-exit"}:
            return None
    if right == "write" and left in ("read", "use", "lend-read"):
        return "write-after-read"
    if left == "write" and right in ("read", "use", "lend-read"):
        return "read-after-write"
    if left == right == "write":
        return "write-after-write"
    return "rights-or-storage-order"


class Obligations:
    def __init__(self, event):
        self.event = event
        self.groups = {name: set() for name in GROUPS}
        if not event.live:
            return
        for a in event.access:
            if not a.region.startswith("@") and a.mode in ("read", "write", "borrow-write", "borrow-read"):
                self.add("memory", ENTRY, "region-entry", a.region, "entry")
        if event.errors:
            self.add("error", ENTRY, "checked-outcome", "Result", "entry")
        for port in event.ports:
            self.add("effect", ENTRY, "port-entry", port, "entry")
        if event.halts:
            self.add("publication", ENTRY, "may-halt", "completion", "entry")
        if event.publish:
            self.add("publication", ENTRY, "return-context", "completion", "entry")

    def add(self, group, producer, reason, resource, span):
        self.groups[group].add((producer, reason, resource, span))

    def consider(self, prior, arm, span, meter):
        event = self.event
        if not event.live:
            return
        meter.spend(1 + len(prior.access) * len(event.access))
        for first in prior.access:
            if not active(first, arm):
                continue
            for second in event.access:
                reason = conflicts(first, second)
                if reason:
                    self.add("memory", prior.id, reason, second.region, span)
        for writer, region in event.writers:
            if writer == prior.id and (arm != "Bounds" or prior.op != "array.write"):
                self.add("memory", writer, "reaching-write", region, span)

        # A checked Result is a value until observed. Keep its check at the
        # original site relative to distinguishable early outcomes and I/O.
        first_visible = bool(prior.ports) or prior.foreign("write", arm)
        next_visible = bool(event.ports) or event.foreign("write", "*")
        first_stop = prior.errors or prior.halts or prior.may_not_return
        next_stop = event.errors or event.halts or event.may_not_return
        if (first_stop and (next_stop or next_visible)) or (first_visible and next_stop):
            self.add("error", prior.id, "outcome-order", "Result", span)
        if first_visible and next_visible:
            self.add("effect", prior.id, "observable-order", "boundary", span)
        if prior.ports and event.ports:
            for port in prior.ports & event.ports:
                self.add("effect", prior.id, "port-order", port, span)
        # A call lacking a termination proof, or a port with a hard-stop
        # outcome may never reach the next operation. Pin the observed prefix,
        # including a foreign RAM read even when its returned SSA value is dead.
        prior_read = prior.foreign("read", arm)
        next_read = event.foreign("read", "*")
        if (prior_read and (event.may_not_return or event.halts)) or (next_read and (prior.may_not_return or prior.halts)):
            self.add("error", prior.id, "read-at-possible-stop", "continuation", span)
        if (prior_read and event.ports) or (next_read and prior.ports):
            self.add("effect", prior.id, "read-at-port", "boundary", span)
        # Observable commits must also respect the scope's surviving rights.
        rights = {"allocate", "move", "write", "borrow-read", "borrow-write", "release", "release-on-exit"}
        prior_rights = any(a.mode in rights and active(a, arm) for a in prior.access)
        next_rights = any(a.mode in rights for a in event.access)
        if (prior_rights and (event.halts or event.may_not_return)) or ((prior.halts or prior.may_not_return) and next_rights):
            self.add("publication", prior.id, "state-at-possible-stop", "completion", span)
        if event.publish and (first_visible or prior_read or first_stop or prior_rights):
            self.add("publication", prior.id, "publish-after", "completion", span)

    def wire(self, location):
        actual = {(producer, resource) for producer, reason, resource, _ in self.groups["memory"]
                  if reason == "reaching-write"}
        if self.event.writers - actual:
            absent = sorted(self.event.writers - actual)[0]
            raise Problem("InvalidMemoryDependency", "W2 reaching writer has no feasible occurrence",
                          location, list(absent), None)
        return {group: [{"from": predecessor, "kind": reason, "resource": resource, "span": span}
                        for predecessor, reason, resource, span in sorted(items)]
                for group, items in self.groups.items()}


class Network:
    def __init__(self, fn, meter):
        self.blocks = {b["id"]: b for b in fn["blocks"]}
        self.events = {}
        self.at = {}
        self.successors = {}
        self.predecessors = {bid: [] for bid in self.blocks}
        by_start = {b: [] for b in self.blocks}
        for edge in fn["edges"]:
            by_start[edge["from"]].append(edge)
        for bid, block in self.blocks.items():
            ordered = []
            for node in nodes(block):
                meter.spend()
                fact = Facts(fn, node, meter)
                self.events[fact.id] = fact
                ordered.append(fact)
            self.at[bid] = ordered
            self.successors[bid] = feasible_edges(block, by_start[bid])
            for target, arm in self.successors[bid]:
                self.predecessors[target].append((bid, arm))
        # Prune ordinary immutable operands from the *history* set unless
        # another operation can change the corresponding storage/rights.
        mutable = {a.region for ev in self.events.values() for a in ev.access if a.mode not in READ_ONLY}
        witnessed = {w for ev in self.events.values() for w, _ in ev.writers}
        self.relevant = {ev.id for ev in self.events.values()
                         if ev.live and (ev.errors or ev.halts or ev.ports or ev.may_not_return or ev.foreign("read", "*") or ev.id in witnessed or
                                         any(a.region in mutable for a in ev.access))}

    def on_edge(self, block_id, arm):
        facts = self.at[block_id]
        return {(ev.id, arm if i == len(facts) - 1 else "*")
                for i, ev in enumerate(facts) if ev.id in self.relevant}


def forward(network, entry, meter):
    """Monotone union of possible earlier occurrences on entry to each block."""
    incoming = {bid: set() for bid in network.blocks}
    reached = {entry}
    queue = deque([entry])
    queued = {entry}
    while queue:
        bid = queue.popleft()
        queued.remove(bid)
        for target, arm in network.successors[bid]:
            meter.spend(1 + len(incoming[bid]) + len(network.at[bid]))
            callers = incoming[bid] | network.on_edge(bid, arm)
            old = incoming[target]
            if target not in reached or not callers <= old:
                reached.add(target)
                old.update(callers)
                if target not in queued:
                    queue.append(target)
                    queued.add(target)
    return incoming


def backward(network, target, meter):
    """Independent predecessor walk; loops close on distinct (block, outgoing arm)."""
    seen = set()
    queue = list(network.predecessors[target])
    previous = set()
    while queue:
        step = queue.pop()
        if step in seen:
            continue
        seen.add(step)
        bid, arm = step
        body = network.at[bid]
        meter.spend(1 + len(body) + len(network.predecessors[bid]))
        for ev in body[:-1]:
            if ev.id in network.relevant:
                previous.add((ev.id, "*"))
        if body[-1].id in network.relevant:
            previous.add((body[-1].id, arm))
        queue.extend(network.predecessors[bid])
    return previous


def node_requirements(network, node, previous, prefix, meter, location):
    obligations = Obligations(network.events[node["id"]])
    if obligations.event.live:
        for ident, arm in previous:
            obligations.consider(network.events[ident], arm, "path", meter)
        for ev in prefix:
            obligations.consider(ev, "*", "block", meter)
    return obligations.wire(location)


def decorate(fn, sfn, budget=100000):
    """Attach operational access descriptors and four typed dependency families."""
    meter = Meter(budget)
    network = Network(fn, meter)
    incoming = forward(network, fn["entry"], meter)
    for bid, block in network.blocks.items():
        prefix = []
        for node in nodes(block):
            loc = node_field(fn, node, "dependencies")
            ev = network.events[node["id"]]
            node["accesses"] = ev.view()
            required = node_requirements(network, node, incoming[bid], prefix, meter, loc)
            node["dependencies"].update(required)
            if ev.id in network.relevant:
                prefix.append(ev)


def difference(expected, given):
    """Small, reproducible counterexample instead of echoing a large graph."""
    if type(given) is not list:
        return "an array of " + str(len(expected)) + " entries", type(given).__name__
    for want, got in zip(expected, given):
        if want != got:
            return want, got
    if len(given) < len(expected):
        return expected[len(given)], "missing"
    return "absent", given[len(expected)]


def check_projection(fn, budget, source_order):
    meter = Meter(budget)
    network = Network(fn, meter)
    for bid, block in network.blocks.items():
        previous = backward(network, bid, meter)
        prefix = []
        for node in nodes(block):
            ev = network.events[node["id"]]
            loc = node_field(fn, node, "dependencies")
            access = ev.view()
            if node.get("accesses") != access:
                expected, got = difference(access, node.get("accesses"))
                raise Problem("InvalidMemoryDependency", "operational accesses from certified W2 states",
                              node_field(fn, node, "accesses"), expected, got)
            expected = node_requirements(network, node, previous, prefix, meter, loc)
            for group, required in expected.items():
                supplied = node["dependencies"].get(group)
                if supplied != required:
                    want, got = difference(required, supplied)
                    raise Problem("InvalidLowering" if source_order else CODES[group],
                                  "source-relative order" if source_order else "required path-relative " + group + " edge",
                                  loc + "/" + group, want, got)
            if ev.id in network.relevant:
                prefix.append(ev)


def check_dependencies(fn, budget=100000):
    check_projection(fn, budget, source_order=False)


def check_lowering_dependencies(fn, sfn, budget=100000):
    """Check order against SIR even if candidate reordered and rebuilt its own graph."""
    original = {block["id"]: block for block in sfn["blocks"]}
    blocks = []
    for block in fn["blocks"]:
        index = {n["origin"]["node"]: n for n in nodes(block)}
        src = original[block["id"]]
        blocks.append({**block, "operations": [index[n["id"]] for n in src["operations"]],
                       "terminator": index[src["terminator"]["id"]]})
    check_projection({**fn, "blocks": blocks}, budget, source_order=True)

