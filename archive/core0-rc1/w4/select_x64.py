"""Select Core0 x86-64 instructions. Distinct OIR, machine block and label namespaces."""
from w1.wire import FORMS
from w3.wire import Problem
from .isa import function_symbol, static_symbol
from .layout import abi, field_layout, indirect, layout


REG_NAMES = {
    "rax": ("al", "ax", "eax"), "rbx": ("bl", "bx", "ebx"),
    "rcx": ("cl", "cx", "ecx"), "rdx": ("dl", "dx", "edx"),
    "rsi": ("sil", "si", "esi"), "rdi": ("dil", "di", "edi"),
}
REG_NAMES.update({f"r{i}": (f"r{i}b", f"r{i}w", f"r{i}d") for i in range(8, 16)})
SIZES = {1: "BYTE", 2: "WORD", 4: "DWORD", 8: "QWORD"}
CC = {"eq": "e", "ne": "ne", "lt": "b", "le": "be", "gt": "a", "ge": "ae"}


def reg(name, size):
    if size == 8:
        return name
    return REG_NAMES[name][{1: 0, 2: 1, 4: 2}[size]]


def address(base, offset=0):
    return "[" + base + (f"{offset:+d}" if offset else "") + "]"


def mem(size, base, offset=0):
    return SIZES[size] + " PTR " + address(base, offset)


def compact(t):
    return isinstance(t, dict) and t.get("result") == "U8.Overflow"


def referent(t):
    return t.get("place", t.get("to", t)) if isinstance(t, dict) else t


class Selection:
    def __init__(self, fn, oir, plan):
        self.fn, self.oir, self.plan = fn, oir, plan
        self.fn_symbol = function_symbol(fn["id"])
        self.vtypes = {v["id"]: v["type"] for v in fn["values"]}
        self.blocks = []
        self.by_source = {}
        self.by_edge = {}
        self.edges = {e["id"]: e for e in fn["edges"]}
        self.targets = {tuple(f["id"]): f for f in oir["functions"]}
        self.decls = {tuple(d["key"]): d for d in oir["types"]}
        self.original = {b["id"]: b for b in fn["blocks"]}
        self.origin = None
        self.source = None
        self.current = None

    def block(self, role, source=None, edge=None):
        label = ".L" + self.fn_symbol + "_" + str(len(self.blocks))
        item = {"id": label, "label": label, "sourceBlock": source, "role": role,
                "edge": edge, "anchors": [], "instructions": [], "successors": [], "terminator": None}
        self.blocks.append(item)
        return item

    def emit(self, mnemonic, *operands):
        self.current["instructions"].append({"mnemonic": mnemonic, "operands": list(operands), "origin": self.origin})

    def jump(self, dest):
        self.emit("jmp", dest["label"])
        self.current.update(successors=[dest["id"]], terminator="jmp")

    def branch(self, condition, yes, no):
        self.emit("j" + condition, yes["label"])
        self.emit("jmp", no["label"])
        self.current.update(successors=[yes["id"], no["id"]], terminator="jmp")

    def offset(self, slot):
        return -self.plan["slots"][slot]["offset"]

    def slot_addr(self, slot, target, delta=0):
        self.emit("lea", target, address("rbp", self.offset(slot) + delta))

    def size(self, t):
        if isinstance(t, dict) and "place" in t:
            return 8
        return layout(t, self.oir)[0]

    def aggregate(self, t):
        return isinstance(t, dict) and ("array" in t or
               ("nominal" in t and self.decls[self.nominal(t)]["kind"] == "record"))

    @staticmethod
    def nominal(t):
        n = t["nominal"]
        return n["project"], n["module"], n["def"]

    def read_mem(self, size, base, target="rax", offset=0):
        if size in (1, 2):
            self.emit("movzx", reg(target, 4), mem(size, base, offset))
        elif size in (4, 8):
            self.emit("mov", reg(target, size), mem(size, base, offset))
        elif size:
            raise Problem("TypeMismatch", "invalid machine scalar width", actual=size)

    def read(self, vid, target="rax"):
        typ = self.vtypes[vid]
        if typ == "Unit":
            self.emit("xor", reg(target, 4), reg(target, 4))
            return
        size = self.size(typ)
        loc = self.plan["values"][vid]
        if loc["kind"] == "literal":
            literal = next(iter(loc["value"].values()))
            self.emit("mov", reg(target, 4), str(int(literal)))
        elif loc["kind"] == "reg":
            self.emit("mov", reg(target, 8 if size == 8 else 4), reg(loc["reg"], 8 if size == 8 else 4))
        elif loc["kind"] == "stack":
            self.read_mem(size, "rbp", target, self.offset(loc["slot"]))
        else:
            raise Problem("InvalidAllocation", "unreadable scalar machine value", actual=vid)

    def write(self, vid, src="rax"):
        typ = self.vtypes[vid]
        if typ == "Unit":
            return
        loc = self.plan["values"][vid]
        size = self.size(typ)
        if loc["kind"] == "reg":
            width = 8 if size == 8 else 4
            self.emit("mov", reg(loc["reg"], width), reg(src, width))
        elif loc["kind"] == "stack":
            self.emit("mov", mem(size, "rbp", self.offset(loc["slot"])), reg(src, size))
        else:
            raise Problem("InvalidAllocation", "result needs a register or frame slot", actual=vid)

    def own_address(self, vid, target):
        loc = self.plan["values"][vid]
        if loc["kind"] != "stack":
            raise Problem("InvalidAllocation", "address-taken owner needs stable storage", actual=vid)
        self.slot_addr(loc["slot"], target)

    def place(self, vid, target):
        typ = self.vtypes[vid]
        if isinstance(typ, dict) and ("ref" in typ or "place" in typ):
            self.read(vid, target)
        else:
            self.own_address(vid, target)

    def copy_bytes(self, size):
        # DF=0 is a System V call boundary invariant. Both addresses are captured
        # before source or destination registers can be overwritten.
        if size:
            self.emit("mov", "ecx", str(size))
            self.emit("rep movsb")

    def copy_value(self, vid, dest):
        typ = self.vtypes[dest]
        src_type = self.vtypes[vid]
        if typ == "Unit":
            return
        if self.aggregate(typ):
            self.place(vid, "rsi")
            self.own_address(dest, "rdi")
            self.copy_bytes(self.size(typ))
        else:
            if isinstance(src_type, dict) and "place" in src_type:
                self.read(vid, "r10")
                self.read_mem(self.size(typ), "r10")
            else:
                self.read(vid)
            self.write(dest)

    def materialize(self, vid, dst, offset=0):
        """Store the value of vid at [dst+offset]. dst is r10 in the caller."""
        t = self.vtypes[vid]
        if t == "Unit":
            return
        if self.aggregate(t):
            self.own_address(vid, "rsi")
            self.emit("lea", "rdi", address(dst, offset))
            self.copy_bytes(self.size(t))
        else:
            self.read(vid)
            self.emit("mov", mem(self.size(t), dst, offset), reg("rax", self.size(t)))

    def read_place(self, dest, base):
        t = self.vtypes[dest]
        if t == "Unit":
            return
        if self.aggregate(t):
            self.emit("mov", "rsi", base)
            self.own_address(dest, "rdi")
            self.copy_bytes(self.size(t))
        else:
            self.read_mem(self.size(t), base)
            self.write(dest)

    def prologue(self):
        p = self.plan
        self.emit("push", "rbp")
        self.emit("mov", "rbp", "rsp")
        if p["frameBytes"]:
            self.emit("sub", "rsp", str(p["frameBytes"]))
        for name, slot in sorted(p["saved"].items()):
            self.emit("mov", mem(8, "rbp", self.offset(slot)), name)
        if p["hiddenResult"] is not None:
            self.emit("mov", mem(8, "rbp", self.offset(p["hiddenResult"])), "rdi")
        # Snapshot *all* incoming ABI registers before any aggregate copy uses
        # rsi/rdi/rcx as string-instruction scratch.
        signature = self.fn["signature"]
        for arg in abi(signature, self.oir)["arguments"]:
            if arg["kind"] == "unit":
                continue
            vid = "p:" + arg["id"]
            t = self.vtypes[vid]
            by_pointer = indirect(t, self.oir)
            size = 8 if by_pointer else self.size(t)
            if arg["kind"] == "stack":
                self.read_mem(size, "rbp", "rax", arg["offset"])
            elif size in (1, 2):
                self.emit("movzx", "eax", reg(arg["reg"], size))
            else:
                self.emit("mov", reg("rax", size), reg(arg["reg"], size))
            if by_pointer:
                slot = p["incomingPointers"][arg["id"]]
                self.emit("mov", mem(8, "rbp", self.offset(slot)), "rax")
            else:
                self.write(vid)
        for name, slot in sorted(p["incomingPointers"].items()):
            vid = "p:" + name
            self.read_mem(8, "rbp", "rsi", self.offset(slot))
            self.own_address(vid, "rdi")
            self.copy_bytes(self.size(self.vtypes[vid]))
        self.jump(self.by_source[self.fn["entry"]])

    def epilogue(self):
        for name, slot in sorted(self.plan["saved"].items()):
            self.read_mem(8, "rbp", name, self.offset(slot))
        self.emit("mov", "rsp", "rbp")
        self.emit("pop", "rbp")
        self.emit("ret")
        self.current["terminator"] = "ret"

    def returned(self, vid=None, error=None):
        t = self.fn["signature"]["result"]
        if t != "Unit":
            if error is None and self.aggregate(t):
                self.own_address(vid, "rsi")
                self.read_mem(8, "rbp", "rdi", self.offset(self.plan["hiddenResult"]))
                self.copy_bytes(self.size(t))
                self.read_mem(8, "rbp", "rax", self.offset(self.plan["hiddenResult"]))
            else:
                if error is None:
                    self.read(vid)
                else:
                    self.emit("mov", "eax", str(FORMS[t["result"]]["err"][error]))
                if indirect(t, self.oir):
                    self.read_mem(8, "rbp", "r10", self.offset(self.plan["hiddenResult"]))
                    self.emit("mov", mem(self.size(t), "r10"), reg("rax", self.size(t)))
                    self.emit("mov", "rax", "r10")
        self.jump(self.exit)

    def call(self, n):
        target = self.targets[tuple(n["callee"])]
        sig = target["signature"]
        convention = abi(sig, self.oir)
        by_id = {p["id"]: v["value"] for p, v in zip(sig["parameters"], n["operands"], strict=True)}
        # Only callee-saved registers and stack slots serve as value homes.
        # Stack operands are written into the permanent outgoing area.
        for arg in convention["arguments"]:
            if arg["kind"] == "unit":
                continue
            vid = by_id[arg["id"]]
            dest = "rax" if arg["kind"] == "stack" else arg["reg"]
            if indirect(self.vtypes[vid], self.oir):
                self.own_address(vid, dest)
            else:
                self.read(vid, dest)
            if arg["kind"] == "stack":
                self.emit("mov", mem(8, "rsp", arg["offset"] - 16), "rax")
        if convention["result"] == "hidden":
            self.own_address(n["result"], "rdi")
        self.emit("call", function_symbol(n["callee"]))
        if convention["result"] == "direct":
            self.write(n["result"])

    def edge_moves(self, edge):
        dest = self.original[edge["to"]]
        scratch = self.plan["edgeTemps"][edge["id"]]
        # Parallel assignment, including backedges that exchange two values.
        for vid, slot in zip(edge["arguments"], scratch, strict=True):
            if slot is not None:
                self.slot_addr(slot, "r10")
                self.materialize(vid, "r10")
        for vid, slot in zip(dest["parameters"], scratch, strict=True):
            if slot is not None:
                self.slot_addr(slot, "r10")
                self.read_place(vid, "r10")
        self.jump(self.by_source[dest["id"]])

    def encode_ok(self, typ):
        if not compact(typ):
            self.emit("shl", "rax", "32")

    def numeric(self, n):
        action = n["opcode"].split(".")[1]
        width8 = n["opcode"].startswith("u8.")
        ids = [v["value"] for v in n["operands"]]
        self.read(ids[0])
        if len(ids) == 2:
            self.read(ids[1], "r10")
        if action == "widen":
            self.write(n["result"])
            return
        if action in CC:
            self.emit("cmp", "eax", "r10d")
            self.emit("set" + CC[action], "al")
            self.emit("movzx", "eax", "al")
            self.write(n["result"])
            return
        failure = "a"
        if action == "convert":
            self.emit("cmp", "eax", "255")
        elif action == "mul":
            # The product of two zero-extended U32s fits 64 bits exactly.
            self.emit("imul", "rax", "r10")
            if width8:
                self.emit("cmp", "rax", "255")
            else:
                self.emit("mov", "r11d", "4294967295")
                self.emit("cmp", "rax", "r11")
        elif action in ("add", "sub"):
            self.emit(action, "eax", "r10d")
            if action == "add" and width8:
                self.emit("cmp", "eax", "255")
            else:
                failure = "b"  # unsigned carry / borrow from the preceding operation
        else:
            raise Problem("UnknownRequiredOp", "no checked arithmetic rule", actual=n["opcode"])
        success = self.block("checked-ok", self.source)
        error = self.block("checked-error", self.source)
        join = self.block("continuation", self.source)
        self.branch(failure, error, success)
        self.current = success
        self.encode_ok(n["type"])
        self.write(n["result"])
        self.jump(join)
        self.current = error
        self.emit("mov", "eax", str(FORMS[n["type"]["result"]]["err"][n["errors"][0]]))
        self.write(n["result"])
        self.jump(join)
        self.current = join

    def port(self, n):
        arg = n["operands"][0]["value"]
        lab = n["opcode"] == "port.emit034"
        if lab:
            self.read(arg)
            temp = self.plan["ioTemp"]
            self.emit("mov", mem(2, "rbp", self.offset(temp)), "ax")
            self.slot_addr(temp, "rsi")
            size = 2
        else:
            self.place(arg, "rsi")
            size = referent(self.vtypes[arg])["array"]
        self.emit("mov", "edi", "1")      # fd = stdout
        self.emit("mov", "edx", str(size))
        self.emit("mov", "eax", "1")      # Linux x86-64 write
        self.emit("syscall")
        success = self.block("port-complete", self.source)
        fail = self.block("port-incomplete", self.source)
        join = self.block("continuation", self.source)
        # Counts > INT32_MAX are valid. Both error and short outcomes retain
        # the prefix of this single completed write attempt.
        self.emit("mov", "r10d", str(size))
        self.emit("cmp", "rax", "r10")
        self.branch("e", success, fail)
        self.current = success
        if not lab:
            self.encode_ok(n["type"])
            self.write(n["result"])
        self.jump(join)
        self.current = fail
        if lab:
            self.emit("mov", "edi", "74")
            self.emit("mov", "eax", "60")
            self.emit("syscall")
            self.current["terminator"] = "syscall"
        else:
            error = self.block("port-error", self.source)
            short = self.block("port-short", self.source)
            self.emit("test", "rax", "rax")
            self.branch("s", error, short)
            for target, name in ((error, "WriteFailure"), (short, "ShortWrite")):
                self.current = target
                self.emit("mov", "eax", str(FORMS[n["type"]["result"]]["err"][name]))
                self.write(n["result"])
                self.jump(join)
        self.current = join

    def operation(self, n):
        op = n["opcode"]
        out = n["result"]
        t = n["type"]
        args = n["args"]
        inputs = [v["value"] for v in n["operands"]]
        if op.startswith(("u8.", "u32.")):
            self.numeric(n)
        elif op in ("copy", "move"):
            self.copy_value(inputs[0], out)
        elif op == "stack.place":
            self.slot_addr(self.plan["objects"][out], "rax")
            self.write(out)
        elif op == "static.place":
            a = args[0]
            key = next(k for k, d in self.decls.items()
                       if k[1:] == (a["module"], a["def"]) and d["kind"] == "static")
            self.emit("lea", "rax", "[rip+" + static_symbol(key) + "]")
            self.write(out)
        elif op in ("borrow.read", "borrow.write"):
            self.place(inputs[0], "rax")
            self.write(out)
        elif op == "borrow.end":
            # AURA's lifetime is a verified compile-time obligation. The anchor
            # records its exact position even though it needs no ISA instruction.
            return
        elif op in ("ref.load", "ref.store"):
            self.place(inputs[0], "r10")
            if op == "ref.load":
                self.read_place(out, "r10")
            else:
                self.materialize(inputs[1], "r10")
        elif op in ("record.make", "array.make"):
            self.own_address(out, "r10")
            if op == "record.make":
                offsets = [field_layout(t, f["field"], self.oir)[0] for f in args[1]]
            else:
                stride = self.size(t["element"])
                offsets = [i * stride for i in range(len(inputs))]
            for offset, vid in zip(offsets, inputs, strict=True):
                self.materialize(vid, "r10", offset)
        elif op == "record.field":
            self.place(inputs[0], "rax")
            offset, _ = field_layout(referent(self.vtypes[inputs[0]]), args[1], self.oir)
            if offset:
                self.emit("mov", "r11d", str(offset))
                self.emit("add", "rax", "r11")
            self.write(out)
        elif op == "enum.make":
            index = self.decls[self.nominal(t)]["variants"].index(args[1])
            self.emit("mov", "eax", str(index))
            self.write(out)
        elif op == "result.ok":
            self.read(inputs[0])
            self.encode_ok(t)
            self.write(out)
        elif op == "result.err":
            self.emit("mov", "eax", str(FORMS[t["result"]]["err"][args[1]]))
            self.write(out)
        elif op == "call":
            self.call(n)
        elif op in ("port.emit034", "port.write"):
            self.port(n)
        else:
            raise Problem("UnknownRequiredOp", "no machine selection rule", actual=op)

    def array_transfer(self, n, edges):
        read = n["opcode"] == "array.read"
        args = [o["value"] for o in n["operands"]]
        t = referent(self.vtypes[args[0]])
        self.read(args[1], "r10")
        self.emit("cmp", "r10d", str(t["array"]))
        ok = self.block("in-bounds", self.source)
        self.branch("b", ok, self.by_edge[edges["Bounds"]["id"]])
        self.current = ok
        self.place(args[0], "r11")
        self.emit("mov", "eax", str(self.size(t["element"])))
        self.emit("imul", "r10", "rax")
        self.emit("add", "r10", "r11")
        if read:
            self.read_place(edges["Ok"]["arguments"][0], "r10")
        else:
            self.materialize(args[2], "r10")
        self.jump(self.by_edge[edges["Ok"]["id"]])

    def cases(self, arms, targets):
        """Compare EAX with tags, using the exhaustive final arm as fallthrough."""
        for code, dest in arms[:-1]:
            after = self.block("next-case", self.source)
            self.emit("cmp", "eax", str(code))
            self.branch("e", targets[dest], after)
            self.current = after
        self.jump(targets[arms[-1][1]])

    def result_transfer(self, n, edges):
        operand = n["operands"][0]["value"]
        t = self.vtypes[operand]
        form = FORMS[t["result"]]
        self.read(operand)
        ok = self.block("result-ok", self.source)
        err = self.block("result-error", self.source)
        if compact(t):
            self.emit("cmp", "eax", "256")
            self.branch("b", ok, err)
        else:
            self.emit("test", "eax", "eax")
            self.branch("e", ok, err)
        self.current = ok
        if not compact(t):
            self.emit("shr", "rax", "32")
        self.write(edges["Ok"]["arguments"][0])
        self.jump(self.by_edge[edges["Ok"]["id"]])
        self.current = err
        if n["opcode"] == "result.propagate":
            mappings = {r["from"]: r["to"] for r in n["args"][2]}
            targets = {name: self.block("propagate-error", self.source) for name in form["errors"]}
        else:
            targets = {name: self.by_edge[edges[name]["id"]] for name in form["errors"]}
        self.cases([(form["err"][e], e) for e in form["errors"]], targets)
        if n["opcode"] == "result.propagate":
            for name, target in targets.items():
                self.current = target
                self.returned(error=mappings[name])

    def terminal(self, n, block):
        op = n["opcode"]
        edges = {self.edges[eid]["arm"]: self.edges[eid] for eid in block["outgoing"]}
        operand = n["operands"][0]["value"] if n["operands"] else None
        if op == "br":
            self.jump(self.by_edge[edges["jump"]["id"]])
        elif op == "condbr":
            self.read(operand)
            self.emit("test", "eax", "eax")
            self.branch("ne", self.by_edge[edges["true"]["id"]], self.by_edge[edges["false"]["id"]])
        elif op == "enum.match":
            self.read(operand)
            variants = self.decls[self.nominal(self.vtypes[operand])]["variants"]
            self.cases(list(enumerate(variants)), {k: self.by_edge[v["id"]] for k, v in edges.items()})
        elif op in ("matchResult", "result.propagate"):
            self.result_transfer(n, edges)
        elif op in ("array.read", "array.write"):
            self.array_transfer(n, edges)
        elif op in ("return", "return.unit"):
            self.returned(operand)
        else:
            raise Problem("UnknownRequiredOp", "no machine terminator selection rule", actual=op)

    def start(self, node):
        self.origin = node["id"]
        self.current["anchors"].append({"oirNode": self.origin, "at": len(self.current["instructions"])})

    def run(self):
        entry = self.block("prologue")
        for block in self.fn["blocks"]:
            self.by_source[block["id"]] = self.block("source", block["id"])
        for eid, edge in self.edges.items():
            self.by_edge[eid] = self.block("edge", edge["from"], eid)
        self.exit = self.block("epilogue")
        self.current = entry
        self.prologue()
        self.current = self.exit
        self.epilogue()
        for block in self.fn["blocks"]:
            self.source = block["id"]
            self.current = self.by_source[self.source]
            for node in block["operations"]:
                self.start(node)
                self.operation(node)
            self.start(block["terminator"])
            self.terminal(block["terminator"], block)
            # Edge entry may have a payload set by the guarded block. Stage
            # all edge arguments before writing a single destination parameter.
            for eid in block["outgoing"]:
                self.current = self.by_edge[eid]
                self.edge_moves(self.edges[eid])
        return self.blocks


def select_function(fn, oir, plan):
    return Selection(fn, oir, plan).run()

