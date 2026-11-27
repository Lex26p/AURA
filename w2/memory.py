"""Core0 ownership, live loans, and definite initialization over all feasible CFG paths.

The worklist lattice is the powerset of finite store states, with union at each block.
Disjuncts keep a block parameter's loan correlated with the edge that supplied it.
Logical leaf intervals represent partially initialized aggregates without expanding arrays.
"""
from collections import deque
from dataclasses import dataclass, field, replace
import json

from w1.wire import Failure, OPS
from .artifact import effect_list
from .flow import edges, positions


def _key(value):
    if "block" in value:
        return "block:" + value["block"] + "/" + value["param"]
    if "param" in value:
        return "param:" + value["param"]
    if "node" in value:
        return "node:" + value["node"]
    return None


def _tag(typ, key):
    return isinstance(typ, dict) and key in typ


def _frozen(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class Address:
    root: str
    lo: int
    hi: int
    region: str
    mode: str = "owner"
    chain: tuple = ()
    holder: str = ""

    def view(self):
        # Logical indices can exceed U32 for nested arrays of zero-size elements.
        return {"root": self.root, "range": [str(self.lo), str(self.hi)], "region": self.region,
                "mode": self.mode, "via": list(self.chain), "holder": self.holder or None}

    def overlaps(self, other):
        if self.root == other.root:
            return self.lo < other.hi and other.lo < self.hi
        # An indirectly loaded foreign reference has no disjointness proof.
        return (self.region == other.region and not self.region.startswith("@") and
                (self.root.startswith("indirect:") or other.root.startswith("indirect:")))


def _set_range(mapping, address, enabled):
    """Assign one Boolean to a half-open interval in a sparse set."""
    lo, hi = address.lo, address.hi
    pieces = []
    for a, b in mapping.get(address.root, ()):
        if b <= lo or hi <= a:
            pieces.append((a, b))
        else:
            if a < lo:
                pieces.append((a, lo))
            if hi < b:
                pieces.append((hi, b))
    if enabled:
        pieces.append((lo, hi))
    merged = []
    for a, b in sorted(pieces):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    if merged:
        mapping[address.root] = tuple(merged)
    else:
        mapping.pop(address.root, None)


def _intersects(mapping, addr):
    return any(a < addr.hi and addr.lo < b for a, b in mapping.get(addr.root, ()))


@dataclass
class State:
    # Values and stored Ref slots hold a provenance, or the diagnostic for a dead right.
    handles: dict = field(default_factory=dict)
    slots: dict = field(default_factory=dict)
    loans: dict = field(default_factory=dict)   # insertion order is acquisition order
    moved: dict = field(default_factory=dict)
    uninit: dict = field(default_factory=dict)
    # Unknown incoming write-Ref contents become initialized by precondition or definite store.
    from_entry: dict = field(default_factory=dict)
    writes: dict = field(default_factory=dict)

    def clone(self):
        return State(**{k: v.copy() for k, v in vars(self).items()})

    def view(self):
        def address(value):
            return value.view() if isinstance(value, Address) else {"invalid": value}

        def ranges(table):
            return {k: [[str(a), str(b)] for a, b in v] for k, v in table.items()}

        return {"rights": {k: address(v) for k, v in self.handles.items()},
                "storedRefs": [{"root": root, "offset": str(i), "right": address(v)}
                               for (root, i), v in sorted(self.slots.items())],
                "loans": [{"id": name, "right": addr.view()} for name, addr in self.loans.items()],
                "moved": ranges(self.moved), "uninitialized": ranges(self.uninit),
                "initializationFromEntry": ranges(self.from_entry),
                "reachingWrites": {k: sorted(v) for k, v in self.writes.items()}}

    def kill_aliases(self, test, reason):
        for table in (self.handles, self.slots):
            for k, addr in table.items():
                if isinstance(addr, Address) and test(addr):
                    table[k] = reason


class Memory:
    def __init__(self, types, key, typed, cfg, budget, requirements):
        self.types, self.key, self.typed, self.cfg = types, key, typed, cfg
        self.budget = budget
        self.sig = types.signatures[key]
        self.requirements = requirements if requirements is not None else {}
        self.required = self.contract_initialization(self.sig)
        self.blocks = {b["id"]: b for b in types.functions[key]["body"]["blocks"]}
        self.where = types.where(key)
        self.widths = {}
        self.spans = {}
        self.static_keys = {(d["key"][1], d["key"][2]): d["key"] for d in types.environment
                            if d["kind"] == "static"}
        self.param_types = {"param:" + p["id"]: p["type"] for p in self.sig["parameters"]}
        self.locations = {n["id"]: types.where(key, n["id"])
                          for b in self.blocks.values() for n in positions(b)}
        self.block_facts = {}
        self.node_facts = {}
        self.node = None

    def fail(self, code, rule, expected=None, actual=None):
        raise Failure(code, "type", self.where, rule, expected, actual)

    def spend(self, amount=1):
        self.budget -= amount
        if self.budget < 0:
            self.fail("ResourceLimit", "bounded Core0 memory fixed point and SIR memory evidence")

    def width(self, typ):
        # By-value nominal chains can be much deeper than one CJ1 document's nesting.
        token = _frozen(typ)
        pending = [(typ, False)]
        while pending:
            t, finish = pending.pop()
            key = _frozen(t)
            if key in self.widths:
                continue
            self.spend()
            fields = {}
            if _tag(t, "nominal"):
                n = t["nominal"]
                fields = self.types.fields.get((n["project"], n["module"], n["def"]), {})
            children = tuple(fields.values()) if fields else (t["element"],) if _tag(t, "array") else ()
            if children and not finish:
                pending.append((t, True))
                pending.extend((child, False) for child in reversed(children))
                continue
            if fields:
                size = 0
                for name, ft in fields.items():
                    width = self.widths[_frozen(ft)]
                    self.spans[key, name] = (size, width)
                    size += width
            elif _tag(t, "array"):
                size = t["array"] * self.widths[_frozen(t["element"])]
            else:
                size = 1
            if size.bit_length() > 4096:
                self.fail("ResourceLimit", "logical component address exceeds the memory analysis budget")
            self.widths[key] = max(1, size)
        return self.widths[token]

    def owner(self, name, typ):
        node = name.removeprefix("node:") if name.startswith("node:") else name
        return Address(name, 0, self.width(typ), "@" + node)

    @staticmethod
    def contract_initialization(sig):
        reads = {e["region"] for e in sig["effects"] if e["kind"] == "Read"}
        explicit = "initialized" in sig["requires"]
        return {p["id"] for p in sig["parameters"] if _tag(t := p["type"], "ref")
                and (t["ref"] == "read" or t["region"] in reads or _tag(t["to"], "ref") or explicit)}

    def start(self):
        state = State()
        for name, typ in self.param_types.items():
            if _tag(typ, "ref"):
                loan = "input:" + name
                address = Address(name, 0, self.width(typ["to"]), typ["region"], typ["ref"], (loan,), name)
                state.handles[name] = address
                state.loans[loan] = address
                if typ["ref"] == "write":
                    _set_range(state.from_entry, address, True)
        return state

    def checked(self, addr):
        if isinstance(addr, str):
            self.fail(addr, "value or borrowed access is no longer live", "live right", addr)
        return addr

    def address(self, state, value, typ):
        name = _key(value)
        if name in state.handles:
            return self.checked(state.handles[name])
        if name is None or _tag(typ, "ref") or _tag(typ, "place"):
            self.fail("DeadLoan", "operand must carry established storage provenance", "live place or Ref", value)
        return self.owner(name, typ)

    def initialized(self, state, addr):
        if _intersects(state.from_entry, addr):
            self.required.add(addr.root.removeprefix("param:"))
        if _intersects(state.moved, addr):
            self.fail("UseAfterMove", "value or component was moved on an incoming path",
                      "initialized live value", addr.view())
        if _intersects(state.uninit, addr):
            self.fail("Uninitialized", "every component being read must be initialized on every incoming path",
                      "initialized range", addr.view())

    def access(self, state, addr, write=False):
        self.spend(1 + len(state.loans))
        if write and addr.mode in ("read", "static"):
            self.fail("IllegalWrite", "the access path must grant exclusive write permission",
                      "owner or write Ref", addr.view())
        for loan, other in state.loans.items():
            if loan not in addr.chain and addr.overlaps(other) and (write or other.mode == "write"):
                self.fail("LoanConflict", "overlapping access conflicts with a live loan", addr.view(), loan)

    def value(self, state, value, typ):
        if _key(value) is None:
            return
        addr = self.address(state, value, typ)
        if not _tag(typ, "ref") and not _tag(typ, "place"):
            self.initialized(state, addr)
            self.access(state, addr)

    def fresh(self, state, addr, uninitialized=False):
        self.spend(1 + len(state.loans) + len(state.handles) + len(state.slots))
        # A repeated allocation or SSA definition starts a new logical instance.
        for loan, other in state.loans.items():
            if addr.overlaps(other):
                self.fail("LoanConflict", "previous instance still has an outstanding loan", addr.root, loan)
        state.kill_aliases(lambda other: other.root == addr.root, "DeadLoan")
        for slot in [s for s in state.slots if s[0] == addr.root]:
            del state.slots[slot]
        state.moved.pop(addr.root, None)
        state.uninit.pop(addr.root, None)
        state.writes.pop(addr.root, None)
        if uninitialized:
            _set_range(state.uninit, addr, True)

    def write(self, state, addr, *, definite=True):
        if definite:
            _set_range(state.moved, addr, False)
            _set_range(state.uninit, addr, False)
            _set_range(state.from_entry, addr, False)
        # Conservatively retain writers to other parts and previous loop iterations.
        state.writes[addr.root] = state.writes.get(addr.root, frozenset()) | {self.node}

    def read(self, state, addr, facts, kind="Read", *, direct=True):
        deps = set(state.writes.get(addr.root, ()))
        if not addr.region.startswith("@"):
            deps.update(state.writes.get("region:" + addr.region, ()))
            if direct:
                facts["effects"].add((kind, addr.region))
        if kind == "Read":
            facts["reads"].add(_frozen({"source": self.node, "place": addr.view(),
                                        "reachingWrites": sorted(deps), "perExecution": True}))
        elif not addr.region.startswith("@"):
            k = "region:" + addr.region
            state.writes[k] = state.writes.get(k, frozenset()) | {self.node}

    def end(self, state, addr):
        self.spend(1 + len(state.loans) + len(state.handles) + len(state.slots))
        if not addr.chain or addr.chain[-1] not in state.loans:
            self.fail("DeadLoan", "borrow.end needs an active loan", "live loan", addr.view())
        loan = addr.chain[-1]
        if any(loan in other.chain[:-1] for other in state.loans.values()):
            self.fail("LoanConflict", "a parent loan must outlive its child", "no live child", loan)
        del state.loans[loan]
        state.kill_aliases(lambda other: loan in other.chain, "DeadLoan")

    def close(self, state):
        closed = []
        for name in reversed(list(state.loans)):
            if not name.startswith("input:"):
                self.end(state, state.loans[name])
                closed.append(name)
        return closed

    def stored(self, state, addr, typ):
        if (addr.root, addr.lo) in state.slots:
            return self.checked(state.slots[addr.root, addr.lo])
        if not addr.region.startswith("@"):
            # A Ref read from an incoming Ref-to-Ref has its own region and access mode.
            root = "indirect:" + addr.root + "/" + str(addr.lo)
            loan = "input:" + root
            target = Address(root, 0, self.width(typ["to"]), typ["region"], typ["ref"], (loan,), root)
            state.loans[loan] = target
            state.slots[addr.root, addr.lo] = target
            return target
        self.fail("DeadLoan", "initialized local reference must carry a live loan", "live stored Ref", addr.view())

    def transfer_ref(self, state, value, addr):
        self.spend(1 + len(state.loans) + len(state.handles) + len(state.slots))
        # An exclusive capability may have aliases introduced by block arguments or projections.
        if any(addr.chain and addr.chain[-1] in other.chain[:-1] for other in state.loans.values()):
            self.fail("LoanConflict", "cannot transfer a parent capability while its child lives")
        if addr.mode == "write":
            state.kill_aliases(lambda other: other.root == addr.root and other.chain == addr.chain, "UseAfterMove")
        elif value is not None and addr.holder:
            state.kill_aliases(lambda other: other.holder == addr.holder, "UseAfterMove")
        if value is not None:
            state.handles[_key(value)] = "UseAfterMove"


    def call(self, state, args, operand_types, j, facts):
        callee = tuple(j["callee"])
        sig = self.types.signatures[callee]
        known = self.requirements.get(callee)
        required = self.contract_initialization(sig)
        if known is not None:
            required.update(known)
        declared = {(e["kind"], e.get("region")) for e in sig["effects"]}
        arguments = []
        regions = {}
        concrete = {}
        declared_names = {mapping["formal"]: mapping["actual"] for mapping in args[1]}
        for formal, v in zip(sig["parameters"], args[2], strict=True):
            ft = formal["type"]
            typ = operand_types[_frozen(v)]
            self.value(state, v, typ)
            if not _tag(ft, "ref"):
                continue
            addr = self.address(state, v, typ)
            self.access(state, addr, ft["ref"] == "write")
            self.spend(1 + len(arguments))
            for prev in arguments:
                if addr.overlaps(prev) and ("write" in (addr.mode, prev.mode)):
                    self.fail("LoanConflict", "overlapping call arguments require compatible shared rights",
                              prev.view(), addr.view())
            arguments.append(addr)
            # Foreign callees may inspect nested readable references as well. Account for
            # their rights and content dependencies at each dereference level.
            while _tag(ft, "ref"):
                r = ft["region"]
                actual_name = declared_names[r]
                origin = concrete.setdefault(actual_name, addr.region)
                if origin != addr.region:
                    self.fail("TypeMismatch", "one actual region must have a consistent storage origin",
                              origin, addr.region)
                regions.setdefault(r, []).append(addr.region.startswith("@"))
                # The pinned body supplies requirements that cannot be inferred from effect
                # labels (e.g. borrow.read). An unknown body must accept only initialized inputs.
                if known is None or formal["id"] in required:
                    self.initialized(state, addr)
                if ("Read", r) in declared:
                    self.access(state, addr)
                    self.read(state, addr, facts, direct=False)
                if ("Write", r) in declared and ft["ref"] == "write":
                    self.access(state, addr, True)
                    self.read(state, addr, facts, "Write", direct=False)
                    self.write(state, addr, definite=False)
                ft = ft["to"]
                if _tag(ft, "ref"):
                    addr = self.stored(state, addr, ft)
                    self.access(state, addr, ft["ref"] == "write")
                    self.spend(1 + len(arguments))
                    for prev in arguments:
                        if addr.overlaps(prev) and ("write" in (addr.mode, prev.mode)):
                            self.fail("LoanConflict", "indirect call argument conflicts with another right")
                    arguments.append(addr)
        private = {r for r, local in regions.items() if all(local)}
        facts["private"] = private if facts["private"] is None else facts["private"] & private

    def bind(self, state, edge, operand_types):
        block = self.blocks[edge["target"]]
        params = block["parameters"]
        # Ok payloads precede explicit arguments. All are Copy values in Core0.
        implicit = len(params) - len(edge["args"])
        transfers = []
        passed = []
        for i, p in enumerate(params):
            name = "block:" + block["id"] + "/" + p["id"]
            typ = self.types.normalize(self.key, p["type"])
            value = None if i < implicit else edge["args"][i - implicit]
            addr = None
            if value is not None:
                src_type = operand_types[_frozen(value)]
                self.value(state, value, src_type)
                if _tag(typ, "ref"):
                    addr = self.address(state, value, src_type)
                    self.spend(1 + len(passed))
                    for other in passed:
                        if addr.overlaps(other) and "write" in (addr.mode, other.mode):
                            self.fail("LoanConflict", "one edge cannot duplicate overlapping exclusive rights",
                                      other.view(), addr.view())
                    passed.append(addr)
            transfers.append((name, typ, addr))
        for name, typ, addr in transfers:
            if addr is None:
                self.fresh(state, self.owner(name, typ))
                state.handles.pop(name, None)
            else:
                state.handles[name] = replace(addr, holder=name) if addr.mode == "read" else addr

    def array(self, state, args, operand_types, op, facts):
        target, index = args[:2]
        typ = operand_types[_frozen(target)]
        array = self.referent(typ)
        size, count = self.width(array["element"]), array["array"]
        known = index.get("u32")
        branches = []
        addr = self.address(state, target, typ)
        self.value(state, index, operand_types[_frozen(index)])
        if op == "array.write":
            self.value(state, args[2], operand_types[_frozen(args[2])])
        if count and (known is None or known < count):
            ok = state.clone()
            element = addr
            if known is not None or count == 1:
                start = addr.lo + (known or 0) * size
                element = replace(addr, lo=start, hi=start + size)
            writing = op == "array.write"
            self.access(ok, element, writing)
            if writing:
                self.write(ok, element, definite=(known is not None or count == 1))
            else:
                self.initialized(ok, element)
            self.read(ok, element, facts, "Write" if writing else "Read")
            branches.append((args[-2], ok))
        if known is None or known >= count:
            branches.append((args[-1], state.clone()))
        return branches

    @staticmethod
    def referent(typ):
        if _tag(typ, "ref"):
            return typ["to"]
        if _tag(typ, "place"):
            return typ["place"]
        return typ

    def step(self, state, node, facts):
        self.node = nid = node["id"]
        self.where = self.locations[nid]
        j = self.typed[nid]
        op, args, result = node["op"], node["args"], j["type"]
        operand_types = {_frozen(a["value"]): a["type"] for a in j["operands"]}
        first = args[0] if args else None
        t = operand_types.get(_frozen(first))
        name = "node:" + nid
        result_addr = None
        branches = None

        if op == "stack.place":
            result_addr = self.owner(name, result["place"])
            self.fresh(state, result_addr, uninitialized=True)
        elif op == "static.place":
            ref = args[0]
            root = "static:" + "/".join(self.static_keys[ref["module"], ref["def"]])
            result_addr = Address(root, 0, self.width(result["place"]), "@" + root, "static")
        elif op == "record.field":
            addr = self.address(state, first, t)
            record = self.referent(t)
            self.width(record)
            offset, size = self.spans[_frozen(record), args[1]]
            result_addr = replace(addr, lo=addr.lo + offset, hi=addr.lo + offset + size)
        elif op in ("borrow.read", "borrow.write"):
            addr = self.address(state, first, t)
            write = op == "borrow.write"
            self.access(state, addr, write)
            if not write:
                self.initialized(state, addr)
            # Opening a fresh generation cannot resurrect a reference to the previous one.
            if nid in state.loans:
                self.fail("LoanConflict", "a borrow at this site is still active on the backedge", None, nid)
            result_addr = replace(addr, mode=result["ref"], chain=addr.chain + (nid,), holder=name)
            state.loans[nid] = result_addr
        elif op == "borrow.end":
            self.end(state, self.address(state, first, t))
        elif op in ("copy", "move"):
            # A scalar literal supplies a fresh temporary on each evaluation.
            if _key(first) is not None:
                addr = self.address(state, first, t)
                if _tag(t, "ref"):
                    if op == "move":
                        self.transfer_ref(state, first, addr)
                    result_addr = addr
                else:
                    if op == "move" and addr.mode != "owner":
                        self.fail("IllegalWrite", "only the owner may move contents out of a place", "owner", addr.view())
                    self.access(state, addr, op == "move")
                    self.initialized(state, addr)
                    if _tag(t, "place"):
                        self.read(state, addr, facts)
                    if _tag(result, "ref"):
                        result_addr = self.stored(state, addr, result)
                        if op == "move" and result_addr.mode == "write":
                            self.transfer_ref(state, None, result_addr)
                    if op == "move":
                        _set_range(state.moved, addr, True)
        elif op in ("ref.load", "ref.store", "port.write"):
            addr = self.address(state, first, t)
            write = op == "ref.store"
            self.access(state, addr, write)
            if write:
                val = args[1]
                vt = operand_types[_frozen(val)]
                self.value(state, val, vt)
                if _tag(vt, "ref"):
                    if not addr.region.startswith("@") or addr.mode == "static":
                        self.fail("DeadLoan", "a stored Ref must remain inside the current frame")
                    incoming = self.address(state, val, vt)
                    if incoming.mode == "write":
                        self.transfer_ref(state, val, incoming)
                    if incoming.mode == "read":
                        incoming = replace(incoming, holder="slot:" + addr.root + "/" + str(addr.lo))
                    state.slots[addr.root, addr.lo] = incoming
                self.write(state, addr)
            elif op != "port.write" or self.referent(t)["array"]:
                self.initialized(state, addr)
                if _tag(result, "ref"):
                    result_addr = self.stored(state, addr, result)
            if op != "port.write" or self.referent(t)["array"]:
                self.read(state, addr, facts, "Write" if write else "Read")
            if op == "port.write":
                facts["effects"].add(("Emit", "stdout"))
        elif op in ("array.write", "array.read"):
            branches = self.array(state, args, operand_types, op, facts)
        elif op == "call":
            self.call(state, args, operand_types, j, facts)
        else:
            for role, arg in zip(OPS[op]["wire"], args, strict=True):
                if role == "v":
                    self.value(state, arg, operand_types[_frozen(arg)])
                elif role in ("values", "fields"):
                    for item in arg:
                        val = item["value"] if role == "fields" else item
                        self.value(state, val, operand_types[_frozen(val)])
            if op == "port.emit034":
                facts["effects"].add(("Emit", "stdout"))
                loans = [loan for loan in state.loans if not loan.startswith("input:")]
                if loans and "releaseLocalLoans" in self.sig["ensures"]:
                    self.fail("ContractMismatch", "hard halt cannot guarantee releaseLocalLoans", [], loans)
                facts["exits"].add(_frozen({"kind": "halt74", "outstanding": loans}))
            elif op in ("return", "return.unit"):
                closed = self.close(state)
                facts["exits"].add(_frozen({"kind": "return", "closed": closed}))
            elif op == "result.propagate":
                closed = self.close(state.clone())
                facts["exits"].add(_frozen({"kind": "errorReturn", "closed": closed}))

        if result_addr is not None:
            if _tag(result, "ref"):
                result_addr = replace(result_addr, holder=name)
            state.handles[name] = result_addr
        elif result is not None:
            self.fresh(state, self.owner(name, result))
            state.handles.pop(name, None)
        if not OPS[op]["terminator"]:
            return None
        if branches is None:
            branches = [(e, state.clone()) for e in edges(node)]
        for edge, outgoing in branches:
            self.bind(outgoing, edge, operand_types)
        return [(edge["target"], outgoing) for edge, outgoing in branches]

    def run(self):
        from hashlib import sha256

        states = {}

        def point(state):
            view = state.view()
            encoded = _frozen(view).encode("utf8")
            self.spend(1 + len(encoded) // 256)
            token = "sha256:" + sha256(b"aura:memory-state:1\0" + encoded).hexdigest()
            states.setdefault(token, view)
            return token

        def node_record():
            return {"before": set(), "after": set(), "effects": set(), "reads": set(), "exits": set(),
                    "edges": set(), "active": set(), "private": None}

        queue = deque()

        def enqueue(block, state, token):
            facts = self.block_facts.setdefault(block, {"in": set(), "out": set()})
            if token not in facts["in"]:
                facts["in"].add(token)
                queue.append((block, state, token))

        entry = self.start()
        enqueue(self.cfg["entry"], entry, point(entry))
        while queue:
            block, state, previous = queue.popleft()
            for node in positions(self.blocks[block]):
                facts = self.node_facts.setdefault(node["id"], node_record())
                facts["before"].add(previous)
                if node["op"] == "call":
                    facts["active"].update(k for k in state.loans if not k.startswith("input:"))
                successors = self.step(state, node, facts)
                if successors:
                    for target, out in successors:
                        after = point(out)
                        self.block_facts[block]["out"].add(after)
                        facts["after"].add(after)
                        facts["edges"].add((target, after))
                        enqueue(target, out, after)
                else:
                    previous = point(state)
                    facts["after"].add(previous)
                    if successors == []:
                        self.block_facts[block]["out"].add(previous)
        nodes = {}
        for nid, f in self.node_facts.items():
            result = {"before": sorted(f["before"]), "after": sorted(f["after"]),
                      "effects": effect_list(f["effects"]),
                      "reads": [json.loads(val) for val in sorted(f["reads"])],
                      "exits": [json.loads(val) for val in sorted(f["exits"])]}
            if f["edges"]:
                result["edges"] = [{"target": t, "state": k} for t, k in sorted(f["edges"])]
            if f["private"] is not None:
                result["privateFormals"] = sorted(f["private"])
                result["activeLocalLoans"] = sorted(f["active"])
            nodes[nid] = result
        blocks = {k: {side: sorted(v) for side, v in f.items()} for k, f in self.block_facts.items()}
        return {"blocks": blocks, "nodes": nodes, "states": states,
                "requiredInitializedParameters": sorted(self.required)}


def analyze(types, key, typed, cfg, *, budget=100000, requirements=None):
    """Return a replayable, source-local certificate or raise a pinned W1 Failure."""
    return Memory(types, key, typed, cfg, budget, requirements).run()
