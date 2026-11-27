"""Snapshot-local declaration resolution and the Core0 single-operation type judgement."""
from graphlib import CycleError, TopologicalSorter
import json

from w1.wire import FORMS, OPS, Failure, Where, cj1

from .flow import positions, references


_TARGET = cj1.data("platform/linux-x64.json")
_SCALARS = {k: (v["size"], v["align"]) for k, v in _TARGET["scalar"].items()}
_LITERALS = {"u8": "U8", "u32": "U32", "bool": "Bool", "unit": "Unit"}


def _check(condition, where, rule, expected=None, actual=None, code="TypeMismatch"):
    if not condition:
        raise Failure(code, "type", where, rule, expected, actual)


def _equal(expected, actual, where, rule):
    _check(expected == actual, where, rule, expected, actual)


def _has(t, name):
    return isinstance(t, dict) and name in t


def _key(address):
    return (address["project"], address["module"], address["def"])


def _address(key):
    project, module, definition = key
    return {"project": project, "module": module, "def": definition}


def _align(offset, alignment):
    return (offset + alignment - 1) // alignment * alignment


def _contains_ref(t):
    while _has(t, "array"):
        t = t["element"]
    return _has(t, "ref")


def _regions(t):
    while _has(t, "ref"):
        yield t["region"]
        t = t["to"]


def _literal(value, where):
    for tag, name in _LITERALS.items():
        if tag in value:
            return name
    raise Failure("TypeMismatch", "type", where, "typed scalar literal", None, value)


class Types:
    """Facts derived from one immutable W1 result. No repository lookups after construction."""

    def __init__(self, model):
        self.functions = {}
        self.signatures = {}
        self.fields = {}
        self.environment = []
        self.contexts = {}
        self.frames = {}
        self._node_context = {}
        self._decl = {}
        self._normal = {}
        self._layouts = {}
        self._static = {}
        self._facts = {}
        # W1 has already guaranteed one provider per ModuleID and legal direct routes.
        self._providers = {module: project for project, module in model["resolvedModules"]}
        self._routes = {(tuple(e["from"]), e["binding"]): (*e["to"], e["definition"])
                        for e in model["importGraph"]["edges"]}
        for pkg in model["packages"]:
            pid = pkg["project"]["id"]
            for mi, module in enumerate(pkg["modules"]):
                mid = module["id"]
                for di, d in enumerate(module["definitions"]):
                    key = (pid, mid, d["id"])
                    self._decl[key] = d
                    self.contexts[key] = Where(revision=pkg["revisionID"], module=mid,
                                               definition=d["id"]).at("modules", mi, "definitions", di)
                    if d["kind"] == "function":
                        self.functions[key] = d
                        for bi, block in enumerate(d["body"]["blocks"]):
                            ctx = self.contexts[key].at("body", "blocks", bi)
                            for ni, n in enumerate(block["operations"]):
                                self._node_context[key, n["id"]] = ctx.at("operations", ni, node=n["id"])
                            n = block["terminator"]
                            self._node_context[key, n["id"]] = ctx.at("terminator", node=n["id"])
        self._prepare_layouts()
        for key in sorted(self._decl):
            self._declaration(key)

    def where(self, key, node=None):
        return self.contexts[key] if node is None else self._node_context[key, node]

    def _target(self, address, where):
        key = (self._providers.get(address["module"]), address["module"], address["def"])
        _check(key in self._decl and address.get("project", key[0]) == key[0], where,
               "known resolved definition", address, None, "MissingTarget")
        return key

    def normalize(self, owner_key, wire_type, where=None):
        """Qualify nominal IDs with the provider project and intern normalized types."""
        where = self.contexts[owner_key] if where is None else where
        cache_key = json.dumps(wire_type, sort_keys=True, separators=(",", ":"))
        if cache_key in self._normal:
            return self._normal[cache_key]
        t = wire_type
        if isinstance(t, str):
            _check(t in _LITERALS.values(), where, "Core0 scalar type", list(_LITERALS.values()), t)
        elif "nominal" in t:
            key = self._target(t["nominal"], where)
            _check(self._decl[key]["kind"] in ("record", "enum"), where, "nominal type declaration")
            t = {"nominal": _address(key)}
        elif "ref" in t:
            t = dict(t, to=self.normalize(owner_key, t["to"], where.at("to")))
        elif "array" in t:
            element = self.normalize(owner_key, t["element"], where.at("element"))
            _check(not _contains_ref(element), where, "array components contain no borrowed references")
            t = {"array": t["array"], "element": element}
        else:
            _check(_has(t, "result") and t["result"] in FORMS, where, "registered Result form", None, t)
        self._normal[cache_key] = t
        return t

    def _prepare_layouts(self):
        dependencies = {}
        for key in sorted(self._decl):
            d = self._decl[key]
            if d["kind"] == "enum":
                self._layouts[key] = _SCALARS["U32"]
            if d["kind"] != "record":
                continue
            where = self.where(key)
            self.fields[key] = fields = {}
            deps = set()
            for i, f in enumerate(d["fields"]):
                ctx = where.at("fields", i, "type")
                t = self.normalize(key, f["type"], ctx)
                _check(not _contains_ref(t), ctx, "record fields contain no borrowed references")
                fields[f["id"]] = t
                while _has(t, "array"):
                    t = t["element"]
                if _has(t, "nominal"):
                    deps.add(_key(t["nominal"]))
            dependencies[key] = sorted(deps)
        try:
            ordered = tuple(TopologicalSorter(dependencies).static_order())
        except CycleError as exc:
            cycle = exc.args[1]
            raise Failure("LayoutLimit", "type", self.where(cycle[0]), "finite by-value nominal layout",
                          "acyclic", [list(k) for k in cycle]) from exc
        for key in ordered:
            if key not in self.fields:
                continue
            alignment = 1
            offset = 0
            for t in self.fields[key].values():
                size, align = self.layout(t, self.where(key))
                offset = _align(offset, align) + size
                alignment = max(alignment, align)
            size = _align(offset, alignment)
            self._size_limit(size, self.where(key))
            self._layouts[key] = size, alignment

    @staticmethod
    def _size_limit(size, where):
        maximum = _TARGET["limits"]["maxObjectBytes"]
        _check(size <= maximum, where, "Core0 object fits target layout", maximum, size, "LayoutLimit")

    def layout(self, t, where):
        if isinstance(t, str):
            return _SCALARS[t]
        if "nominal" in t:
            return self._layouts[_key(t["nominal"])]
        if "ref" in t:
            # The referent must also be a representable type, regardless of pointer size.
            self.layout(t["to"], where)
            return _SCALARS["Ref"]
        if "array" in t:
            size, align = self.layout(t["element"], where)
            size *= t["array"]
            self._size_limit(size, where)
            return size, align
        return (4, 4) if FORMS[t["result"]]["codec"] == "eax.u8-overflow/1" else (8, 4)

    def _declaration(self, key):
        d = self._decl[key]
        kind = d["kind"]
        where = self.where(key)
        if kind == "function":
            sig = d["body"]["contract"]
            ctx = where.at("body", "contract")
            params = []
            for i, p in enumerate(sig["parameters"]):
                loc = ctx.at("parameters", i, "type")
                t = self.normalize(key, p["type"], loc)
                self.layout(t, loc)
                params.append(dict(p, type=t))
            t = self.normalize(key, sig["result"], ctx.at("result"))
            _check(not _contains_ref(t), ctx.at("result"), "a synchronous Ref cannot escape through return")
            self.layout(t, ctx.at("result"))
            self.signatures[key] = dict(sig, parameters=params, result=t)
            return
        row = {"key": list(key), "kind": kind}
        if kind == "static":
            t = self.normalize(key, d["type"], where.at("type"))
            _check(not _contains_ref(t), where, "static lifetime excludes borrowed references")
            size, align = self.layout(t, where)
            self._static[key] = t
            self._constant(key, d["initial"], t, where.at("initial"))
            row.update(type=t, initial=d["initial"])
        else:
            size, align = self._layouts[key]
            if kind == "enum":
                row["variants"] = d["variants"]
            else:
                row["fields"] = [{"id": name, "type": t} for name, t in self.fields[key].items()]
        self.environment.append(dict(row, size=size, align=align))

    def _constant(self, owner, value, expected, where):
        if "array" in value:
            _check(_has(expected, "array"), where, "array initializer requires array type", expected)
            _equal(expected["array"], len(value["array"]), where, "array initializer length")
            for i, item in enumerate(value["array"]):
                self._constant(owner, item, expected["element"], where.at("array", i))
        elif "record" in value or "enum" in value:
            kind = "record" if "record" in value else "enum"
            key = self._target(value[kind], where)
            _equal(expected, {"nominal": _address(key)}, where, "static nominal initializer identity")
            _equal(kind, self._decl[key]["kind"], where, "initializer declaration kind")
            if kind == "record":
                fields = self.fields[key]
                for i, f in enumerate(value["fields"]):
                    self._constant(owner, f["value"], fields[f["field"]], where.at("fields", i, "value"))
        elif "form" in value:
            _equal(expected, {"result": value["form"]}, where, "static registered Result identity")
            if "ok" in value:
                self._constant(owner, value["ok"], FORMS[value["form"]]["payload"], where.at("ok"))
        else:
            _equal(expected, _literal(value, where), where, "static initializer type")

    def function(self, key, blocks_order_or_none=None):
        if key not in self._facts:
            self._facts[key] = _Function(self, key, blocks_order_or_none).check()
        return self._facts[key]

class _Function:
    def __init__(self, types, key, block_order):
        self.types = types
        self.key = key
        self.sig = types.signatures[key]
        self.params = {p["id"]: p["type"] for p in self.sig["parameters"]}
        self.external = {r for t in self.params.values() for r in _regions(t)}
        body = types.functions[key]["body"]
        self.blocks = {b["id"]: b for b in body["blocks"]}
        self.nodes = {}
        self.block_types = {}
        self.facts = {}
        self.roots = {}
        self.writable = {}
        self.frame = 0
        for bi, block in enumerate(body["blocks"]):
            ctx = types.where(key).at("body", "blocks", bi)
            params = {}
            for pi, p in enumerate(block["parameters"]):
                loc = ctx.at("parameters", pi, "type")
                t = types.normalize(key, p["type"], loc)
                types.layout(t, loc)
                params[p["id"]] = t
            self.block_types[block["id"]] = params
        # A traversal hint may contain reachable blocks only. Every source block is typed.
        hint = [] if block_order is None else [b if isinstance(b, str) else b["id"] for b in block_order]
        for block in dict.fromkeys([*hint, *self.blocks]):
            b = self.blocks[block]
            for n in positions(b):
                self.nodes[n["id"]] = n

    def check(self):
        deps = {nid: list(dict.fromkeys(v["node"] for v in references(n) if "node" in v))
                for nid, n in self.nodes.items()}
        try:
            ordered = tuple(TopologicalSorter(deps).static_order())
        except CycleError as exc:
            nid = exc.args[1][0]
            raise Failure("InvalidControlFlow", "type", self.types.where(self.key, nid),
                          "finite dominating value definition", "acyclic", exc.args[1]) from exc
        for nid in ordered:
            self.operation(self.nodes[nid])
        self.types.frames[self.key] = self.frame
        return self.facts

    def value(self, v):
        if "node" in v:
            return self.facts[v["node"]]["type"]
        if "block" in v:
            return self.block_types[v["block"]][v["param"]]
        if "param" in v:
            return self.params[v["param"]]
        return _literal(v, self.where)

    def place(self, v, *, write=False, allow_owner=False):
        """Get referent, origin and mode without silently dereferencing scalar operands."""
        t = self.value(v)
        if _has(t, "ref"):
            target, region, writable = t["to"], t["region"], t["ref"] == "write"
        elif _has(t, "place"):
            nid = v["node"]
            target, region, writable = t["place"], self.roots[nid], self.writable[nid]
        else:
            _check(allow_owner and ("param" in v or "node" in v), self.where,
                   "operand designates a local owner, place or live Ref", None, t)
            if "block" in v:
                region = "@block:" + v["block"] + "/" + v["param"]
            elif "param" in v:
                region = "@param:" + v["param"]
            else:
                region = "@" + v["node"]
            target, writable = t, True
        _check(not write or writable, self.where, "exclusive or owning write right", "write",
               "read", "IllegalWrite")
        return target, region, writable

    def nominal(self, t, kind):
        _check(_has(t, "nominal"), self.where, "expected nominal " + kind, kind, t)
        key = _key(t["nominal"])
        _equal(kind, self.types._decl[key]["kind"], self.where, "nominal declaration kind")
        return key

    def form(self, t):
        _check(_has(t, "result"), self.where, "registered Result operand", "Result", t)
        return FORMS[t["result"]]

    def compatible(self, expected, actual, where, local_bindings, rule):
        """A declared, unanchored region can name a local borrow for this transfer."""
        while _has(expected, "ref") and _has(actual, "ref"):
            _equal(expected["ref"], actual["ref"], where, rule + " / Ref mode")
            formal = expected["region"]
            concrete = actual["region"]
            if concrete.startswith("@") and formal not in self.external:
                prior = local_bindings.setdefault(formal, concrete)
                _equal(prior, concrete, where, "same region has a consistent local origin")
            else:
                prior = local_bindings.setdefault(formal, formal)
                _equal(prior, concrete, where, rule + " / Ref region")
            expected = expected["to"]
            actual = actual["to"]
        _equal(expected, actual, where, rule)

    def edge(self, edge, payload=None):
        params = list(self.block_types[edge["target"]].values())
        actual = ([] if payload is None else [payload]) + [self.value(v) for v in edge["args"]]
        _equal(len(params), len(actual), self.where, "edge arity including implicit payload")
        bindings = {}
        for expected, given in zip(params, actual, strict=True):
            self.compatible(expected, given, self.where, bindings, "edge operand type")

    def call(self, args):
        address, pairs, values = args
        if "local" in address:
            callee = (*self.key[:2], address["local"])
        else:
            callee = self.types._routes[self.key[:2], address["binding"]]
        sig = self.types.signatures[callee]
        mapping = {p["formal"]: p["actual"] for p in pairs}
        _check(len(mapping) == len(pairs) and set(mapping) == set(sig["regions"]),
               self.where, "complete unique callee region substitution")
        bound = {}
        for i, (p, v) in enumerate(zip(sig["parameters"], values, strict=True)):
            t = p["type"]
            actual = self.value(v)
            while _has(t, "ref") and _has(actual, "ref"):
                _equal(t["ref"], actual["ref"], self.where.at("args", 2, i), "argument Ref mode")
                name = mapping[t["region"]]
                r = actual["region"]
                if r.startswith("@") and name not in self.external:
                    resolved = bound.setdefault(name, r)
                else:
                    resolved = bound.setdefault(name, name)
                _equal(resolved, r, self.where.at("args", 2, i), "argument Ref region")
                t, actual = t["to"], actual["to"]
            _equal(t, actual, self.where.at("args", 2, i), "ordered call argument type")
        return callee, {f: bound.get(r, r) for f, r in mapping.items()}, sig["result"]

    def operation(self, n):
        op, args, nid = n["op"], n["args"], n["id"]
        self.where = self.types.where(self.key, nid)
        where = self.where
        operands = [{"value": v, "type": self.value(v)} for v in references(n)]
        meta = OPS[op]
        errors = list(meta["errors"])
        out = None
        callee = None
        region_map = None
        if op.startswith(("u8.", "u32.")):
            for i, expected in enumerate(meta["inputs"]):
                _equal(expected, operands[i]["type"], where.at("args", i), "exact numeric operand type")
            name = meta["result"]
            out = {"result": name} if name in FORMS else name
        elif op in ("copy", "move"):
            t = self.value(args[0])
            out = t["place"] if _has(t, "place") else t
            if op == "copy":
                _check(not _has(out, "ref") or out["ref"] == "read", where, "copyable source type", None, out)
        elif op == "stack.place":
            t = self.types.normalize(self.key, args[0], where.at("args", 0))
            size, align = self.types.layout(t, where)
            self.frame = _align(self.frame, align) + size
            limit = _TARGET["limits"]["maxFrameBytes"]
            _check(self.frame <= limit, where, "local stack storage fits target frame", limit, self.frame, "LayoutLimit")
            self.roots[nid], self.writable[nid] = "@" + nid, True
            out = {"place": t}
        elif op == "static.place":
            key = self.types._target(args[0], where)
            self.roots[nid], self.writable[nid] = "@static:" + "/".join(key), False
            out = {"place": self.types._static[key]}
        elif op.startswith("borrow."):
            if op == "borrow.end":
                _check(_has(self.value(args[0]), "ref"), where, "end a Ref loan")
                out = "Unit"
            else:
                mode = op.split(".")[1]
                t, region, _ = self.place(args[0], write=mode == "write", allow_owner=True)
                out = {"ref": mode, "region": region, "to": t}
        elif op == "ref.load":
            out, _, _ = self.place(args[0])
            _check(not _has(out, "ref") or out["ref"] == "read", where, "ref.load returns a copyable value")
        elif op == "ref.store":
            t, region, _ = self.place(args[0], write=True)
            if _has(t, "ref"):
                _check(region.startswith("@") and not region.startswith("@static:"), where,
                       "stored borrow stays in its local lifetime")
            self.compatible(t, self.value(args[1]), where.at("args", 1), {}, "stored value type")
            out = "Unit"
        elif op == "record.make":
            out = self.types.normalize(self.key, args[0], where)
            key = self.nominal(out, "record")
            fields = self.types.fields[key]
            for i, f in enumerate(args[1]):
                _equal(fields[f["field"]], self.value(f["value"]), where.at("args", 1, i), "nominal field type")
        elif op == "record.field":
            t, region, writable = self.place(args[0], allow_owner=True)
            key = self.nominal(t, "record")
            self.roots[nid], self.writable[nid] = region, writable
            out = {"place": self.types.fields[key][args[1]]}
        elif op == "enum.make":
            out = self.types.normalize(self.key, args[0], where)
            key = self.nominal(out, "enum")
            _check(args[1] in self.types._decl[key]["variants"], where, "declared enum variant",
                   None, args[1], "BadVariant")
        elif op in ("enum.match", "matchResult"):
            t = self.value(args[0])
            payload = None
            if op == "enum.match":
                variants = self.types._decl[self.nominal(t, "enum")]["variants"]
            else:
                form = self.form(t)
                variants = ["Ok", *form["errors"]]
                payload = form["payload"]
            tags = sorted(c["tag"] for c in args[1])
            _check(sorted(variants) == tags, where, "one edge per variant",
                   sorted(variants), tags, "IncompleteMatch")
            for c in args[1]:
                self.edge(c["edge"], payload if c["tag"] == "Ok" else None)
        elif op == "array.make":
            out = self.types.normalize(self.key, args[0], where)
            _check(_has(out, "array"), where, "array.make requires a fixed array type")
            self.types.layout(out, where)
            _equal(out["array"], len(args[1]), where, "array.make element count")
            for i, v in enumerate(args[1]):
                _equal(out["element"], self.value(v), where.at("args", 1, i), "array element type")
        elif op in ("array.read", "array.write"):
            write = op == "array.write"
            t, _, _ = self.place(args[0], write=write, allow_owner=True)
            _check(_has(t, "array"), where, "fixed-length array place", None, t)
            _equal("U32", self.value(args[1]), where.at("args", 1), "unsigned array index")
            if write:
                _equal(t["element"], self.value(args[2]), where.at("args", 2), "array element type")
            self.edge(args[-2], None if write else t["element"])
            self.edge(args[-1])
        elif op in ("result.ok", "result.err"):
            out = {"result": args[0]}
            form = self.form(out)
            if op == "result.ok":
                _equal(form["payload"], self.value(args[1]), where.at("args", 1), "registered Ok payload")
            else:
                _check(args[1] in form["errors"], where, "registered Err code", form["errors"], args[1], "BadTag")
                errors = [args[1]]
        elif op == "result.propagate":
            src = self.form(self.value(args[0]))
            dst = self.form(self.sig["result"])
            sources = sorted(m["from"] for m in args[2])
            _check(sorted(src["errors"]) == sources, where, "complete unique error mapping",
                   sorted(src["errors"]), sources, "IncompleteMatch")
            targets = {m["to"] for m in args[2]}
            _check(targets <= set(dst["errors"]), where, "registered enclosing Err codes",
                   dst["errors"], sorted(targets), "BadTag")
            errors = [code for code in dst["errors"] if code in targets]
            self.edge(args[1], src["payload"])
        elif op == "br":
            self.edge(args[0])
        elif op == "condbr":
            _equal("Bool", self.value(args[0]), where.at("args", 0), "branch condition")
            self.edge(args[1])
            self.edge(args[2])
        elif op == "call":
            callee, region_map, out = self.call(args)
            if _has(out, "result"):
                errors = list(self.form(out)["errors"])
        elif op == "port.emit034":
            _equal({"result": "U8.Overflow"}, self.value(args[0]), where, "stdout034 codec")
            out = "Unit"
        elif op == "port.write":
            t, _, _ = self.place(args[0], allow_owner=True)
            _check(_has(t, "array") and t["element"] == "U8", where, "stdout byte array", "[N]U8", t)
            out = {"result": meta["result"]}
        elif op in ("return", "return.unit"):
            t = "Unit" if op == "return.unit" else self.value(args[0])
            _equal(self.sig["result"], t, where, "declared return type")
        else:
            raise Failure("UnknownRequiredOp", "type", where, "Core0 type judgement", None, op)
        fact = {"type": out, "operands": operands, "callee": list(callee) if callee else None, "errors": errors}
        if region_map is not None:
            fact["regionMap"] = region_map
        self.facts[nid] = fact
