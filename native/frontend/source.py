"""Construction helpers for canonical Core0 blocks. Only used to publish the CJ1 source."""
from w2.tests import programs as c


from .abi import MISSING, WORDS, RAW, KIND, START, STOP, END, VALUE, TEXTSTART, TEXTLEN, TEXT, COUNT, FAULT, VOCAB
_keys = []


def key(text):
    if text not in _keys:
        _keys.append(text)
    return _keys.index(text)


def vocabulary():
    words = [0] * (len(_keys) * 2)
    for i, text in enumerate(_keys):
        data = text.encode("utf8")
        words[2*i:2*i+2] = [VOCAB + len(words), len(data)]
        words.extend(data)
    if VOCAB + len(words) > 120000:
        raise ValueError("vocabulary exceeds the reserved arena")
    return words


class Fn:
    """One AURA function over the caller's arena and zero or more U32 scalars."""

    def __init__(self, name, args=(), *, failure=4):
        self.name = name
        self.args = tuple(args)
        self.locals = {}
        self.blocks = []
        self.serial = 0
        self.failure = failure
        self.needs_failure = False
        self.label("entry")

    def new(self, prefix="b"):
        self.serial += 1
        return f"{prefix}{self.serial}"

    def label(self, name, params=()):
        if self.blocks and self.blocks[-1]["terminator"] is None:
            self.jump(name)
        self.blocks.append(c.block(name, [], None, params))

    def value(self, item):
        if type(item) is int:
            return {"u32": item}
        if isinstance(item, str):
            if item in self.locals:
                return self.op("ref.load", self.locals[item])
            if item not in self.args and item != "mem":
                raise ValueError(f"{self.name}: unknown local {item}")
            return c.p(item)
        return item

    def op(self, op, *args):
        name = self.new("n")
        self.blocks[-1]["operations"].append(c.n(name, op, *args))
        return c.v(name)

    def term(self, op, *args):
        if self.blocks[-1]["terminator"] is not None:
            raise ValueError((self.name, "two terminators", self.blocks[-1]["id"]))
        self.blocks[-1]["terminator"] = c.n(self.new("t"), op, *args)

    def set(self, local, value):
        value = self.value(value)
        if local not in self.locals:
            self.locals[local] = c.v(self.new("place"))
        self.op("ref.store", self.locals[local], value)

    def jump(self, label):
        self.term("br", c.edge(label))

    def branch(self, condition, yes, no):
        self.term("condbr", self.value(condition), c.edge(yes), c.edge(no))

    def ret(self, value):
        self.term("return", self.value(value))

    def call(self, name, *args):
        return self.op("call", {"local": name}, [{"formal":"r", "actual":"r"}],
                       [c.p("mem"), *(self.value(x) for x in args)])

    def _arith(self, name, a, b):
        value = self.op("u32." + name + ".checked", self.value(a), self.value(b))
        err = "Underflow" if name == "sub" else "Overflow"
        ok = self.new("ok")
        self.needs_failure = True
        self.term("matchResult", value, [{"tag":"Ok","edge":c.edge(ok)},
                                       {"tag":err,"edge":c.edge("arenaFailure")}])
        self.label(ok, [c.param("v", "U32")])
        return c.bp(ok, "v")

    def add(self, a, b): return self._arith("add", a, b)
    def sub(self, a, b): return self._arith("sub", a, b)
    def mul(self, a, b): return self._arith("mul", a, b)
    def eq(self, a, b): return self.op("u32.eq", self.value(a), self.value(b))
    def ne(self, a, b): return self.op("u32.ne", self.value(a), self.value(b))
    def lt(self, a, b): return self.op("u32.lt", self.value(a), self.value(b))
    def le(self, a, b): return self.op("u32.le", self.value(a), self.value(b))
    def gt(self, a, b): return self.op("u32.gt", self.value(a), self.value(b))
    def ge(self, a, b): return self.op("u32.ge", self.value(a), self.value(b))

    def rd(self, index):
        ok = self.new("read")
        self.needs_failure = True
        self.term("array.read", c.p("mem"), self.value(index), c.edge(ok), c.edge("arenaFailure"))
        self.label(ok, [c.param("v", "U32")])
        return c.bp(ok, "v")

    def wr(self, index, value):
        ok = self.new("write")
        self.needs_failure = True
        self.term("array.write", c.p("mem"), self.value(index), self.value(value), c.edge(ok), c.edge("arenaFailure"))
        self.label(ok)

    def done(self):
        if self.blocks[-1]["terminator"] is None:
            raise ValueError((self.name, "missing return", self.blocks[-1]["id"]))
        if self.needs_failure:
            self.label("arenaFailure")
            self.ret(self.failure)
        self._block_arguments()
        arena = c.ref("write", "r", {"array":WORDS, "element":"U32"})
        return c.fn(self.name, [c.param("mem", arena), *(c.param(a, "U32") for a in self.args)],
                    "U32", self.blocks, regions=["r"], effects=[c.eff("Read","r"), c.eff("Write","r")])

    def _block_arguments(self):
        # Local counters are scalar Core0 values. Pass only live counters to successor blocks.
        from w2.flow import edges
        names = {place["node"]: name for name, place in self.locals.items()}
        if not names:
            return
        def variable(node):
            if node["op"] in ("ref.load", "ref.store"):
                return names.get(node["args"][0].get("node"))
            return None
        live, uses, writes, successors = {}, {}, {}, {}
        for block in self.blocks:
            name = block["id"]
            uses[name], writes[name] = set(), set()
            for node in block["operations"]:
                var = variable(node)
                if var is not None:
                    if node["op"] == "ref.store":
                        writes[name].add(var)
                    elif var not in writes[name]:
                        uses[name].add(var)
            successors[name] = [e["target"] for e in edges(block["terminator"])]
            live[name] = set(uses[name])
        changed = True
        while changed:
            changed = False
            for name in reversed(live):
                needed = uses[name].union(*(live[s] - writes[name] for s in successors[name]))
                if needed != live[name]:
                    live[name] = needed
                    changed = True
        for block in self.blocks:
            name = block["id"]
            values = {}
            for var in sorted(live[name]):
                if name == "entry":
                    values[var] = c.p(var) if var in self.args else {"u32":0}
                else:
                    ident = "local." + var
                    block["parameters"].append(c.param(ident, "U32"))
                    values[var] = c.bp(name, ident)
            ops = []
            for node in block["operations"]:
                var = variable(node)
                if var is not None:
                    if node["op"] == "ref.store":
                        values[var] = node["args"][1]
                        continue
                    node = c.n(node["id"], "copy", values[var])
                ops.append(node)
            block["operations"] = ops
            for edge in edges(block["terminator"]):
                edge["args"].extend(values[v] for v in sorted(live[edge["target"]]))


def helpers():
    funcs = []
    for name in ("equal", "literal"):
        f = Fn(name, ("a", "b"))
        f.branch(f.ge("a", f.rd(COUNT)), "no", "left")
        f.label("left")
        f.set("i", f.add(TEXT, f.rd(f.add(TEXTSTART, "a"))))
        f.set("len", f.rd(f.add(TEXTLEN, "a")))
        if name == "literal":
            f.set("meta", f.add(VOCAB, f.mul("b", 2)))
            f.set("j", f.rd("meta"))
            length = f.rd(f.add("meta", 1))
        else:
            f.branch(f.ge("b", f.rd(COUNT)), "no", "right")
            f.label("right")
            f.set("j", f.add(TEXT, f.rd(f.add(TEXTSTART, "b"))))
            length = f.rd(f.add(TEXTLEN, "b"))
        f.branch(f.eq("len", length), "test", "no")
        f.label("test")
        f.branch(f.eq("len", 0), "yes", "byte")
        f.label("byte")
        f.branch(f.eq(f.rd("i"), f.rd("j")), "advance", "no")
        f.label("advance")
        for cursor in ("i", "j"):
            f.set(cursor, f.add(cursor, 1))
        f.set("len", f.sub("len", 1))
        f.jump("test")
        f.label("yes"); f.ret(1)
        f.label("no"); f.ret(0)
        funcs.append(f.done())
    f = Fn("field", ("obj", "lit"), failure=MISSING)
    f.branch(f.ge("obj", f.rd(COUNT)), "no", "kind")
    f.label("kind")
    f.branch(f.eq(f.rd(f.add(KIND,"obj")), 1), "object", "no")
    f.label("object")
    f.set("i", f.add("obj", 1))
    f.set("limit", f.rd(f.add(END, "obj")))
    f.label("test")
    f.branch(f.lt("i","limit"), "check", "no")
    f.label("check")
    f.branch(f.eq(f.call("literal","i","lit"), 1), "hit", "skip")
    f.label("skip")
    f.set("i", f.rd(f.add(END, f.add("i",1))))
    f.jump("test")
    f.label("hit"); f.ret(f.add("i",1))
    f.label("no"); f.ret(MISSING)
    return funcs + [f.done()]
