"""Lower checked Core1 places, aggregates and calls to Linux x86-64.

The private calling convention passes a result destination in rdi and a table
of argument addresses in rsi. Value arguments have already been copied at the
call site. A mutable argument is the address of the original borrowed place.
No reference to a temporary escapes the call.
"""
from collections import Counter
import json
from pathlib import Path
import shutil

from allocation_link import CC_FLAGS, LD_FLAGS, RUNTIME, command, inspect_image
from publication import file_hash
from w5 import elf


HERE = Path(__file__).resolve().parent


def asm_name(name):
    return "aura_place_" + name.encode("utf8").hex()


def rounded(n, alignment):
    return ((n + alignment - 1) // alignment) * alignment


class Function:
    def __init__(self, plan, function, functions=None):
        self.plan = plan
        self.vec_reserve = "aura_region_vec_reserve" if plan.get("regionModel") else "aura_r11_reserve"
        self.vec_drop = "aura_region_vec_finish" if plan.get("regionModel") else "aura_r11_drop"
        self.fn = function
        self.types = plan["types"]
        self.functions = functions if functions is not None else {f["id"]: f for f in plan["functions"]}
        self.lines = []
        self.depth = self.high = self.serial = 0
        self.places = {}
        self.param_names = set()
        self.result = self.slot(1)
        self.end = self.label()
        self.trap = self.label()
        for name, typ, *_ in function["params"]:
            self.param_names.add(name)
            self.places[name] = typ, self.slot(1)
        for name, typ in function["locals"]:
            self.places[name] = typ, self.slot(self.words(typ))

    def emit(self, *instructions):
        self.lines.extend(instructions)

    def label(self):
        self.serial += 1
        return ".L" + asm_name(self.fn["id"]) + "_" + str(self.serial)

    def slot(self, words):
        self.depth += words * 8
        self.high = max(self.high, self.depth)
        return -self.depth

    def words(self, typ):
        return self.types[typ]["words"]

    def type_of(self, expr):
        key = json.dumps(expr, separators=(",", ":"), ensure_ascii=False)
        return self.fn["exprTypes"][key]

    def field(self, typ, name):
        if "offsets" in self.types[typ]:
            layout = self.types[typ]
            for (field, child), offset in zip(layout["fields"], layout["offsets"], strict=True):
                if field == name:
                    return child, offset
            raise ValueError(f"unresolved checked field {typ}.{name}")
        offset = 0
        for field, part in self.types[typ]["fields"]:
            if field == name:
                return part, offset
            offset += self.words(part) * 8
        raise ValueError(f"unresolved checked field {typ}.{name}")

    def variant(self, typ, name):
        return next((i, part) for i, (tag, part) in enumerate(self.types[typ]["variants"]) if tag == name)

    def address(self, place, reg):
        root, *path = place.split(".")
        typ, slot = self.places[root]
        self.emit(f"{'movq' if root in self.param_names else 'leaq'} {slot}(%rbp),{reg}")
        offset = 0
        for member in path:
            typ, delta = self.field(typ, member)
            offset += delta
        if offset:
            self.emit(f"addq ${offset},{reg}")
        return typ

    def copy(self, words):
        """Copy rsi to rdi. Checked source/destination either coincide or are disjoint."""
        if words == 1:
            self.emit("movq (%rsi),%rax", "movq %rax,(%rdi)")
        else:
            self.emit(f"movq ${words},%rcx", "rep movsq")

    def zero(self, dest, words):
        if words == 1:
            self.emit(f"movq $0,{dest}(%rbp)")
        else:
            self.emit(f"leaq {dest}(%rbp),%rdi", f"movq ${words},%rcx", "xorl %eax,%eax", "rep stosq")

    def value(self, expr):
        pos = self.slot(self.words(self.type_of(expr)))
        self.evaluate(expr, pos)
        return pos

    def evaluate(self, expr, dest):
        saved = self.depth
        self.expression(expr, dest)
        self.depth = saved

    def expression(self, expr, dest):
        out = f"{dest}(%rbp)"
        if isinstance(expr, int):
            self.emit(f"movabsq ${int(expr)},%rax", f"movq %rax,{out}")
            return
        if isinstance(expr, str):
            self.address(expr, "%rsi")
            self.emit(f"leaq {out},%rdi")
            self.copy(self.words(self.type_of(expr)))
            return
        op, *args = expr
        if op == "as":
            self.evaluate(args[1], dest)
        elif op == "record":
            for sub, (field, _) in zip(args[1:], self.types[args[0]]["fields"], strict=True):
                _, offset = self.field(args[0], field)
                self.evaluate(sub, dest + offset)
        elif op == "field":
            source, field = args
            slot = self.value(source)
            typ, offset = self.field(self.type_of(source), field)
            self.emit(f"leaq {slot + offset}(%rbp),%rsi", f"leaq {out},%rdi")
            self.copy(self.words(typ))
        elif op == "variant":
            typ, tag, *payload = args
            index, _ = self.variant(typ, tag)
            self.zero(dest, self.words(typ))
            self.emit(f"movq ${index},{out}")
            if payload:
                self.evaluate(payload[0], dest + self.types[typ].get("payloadOffset",8))
        elif op in ("is", "payload"):
            source, tag = args
            slot = self.value(source)
            index, payload = self.variant(self.type_of(source), tag)
            self.emit(f"cmpq ${index},{slot}(%rbp)")
            if op == "is":
                self.emit("sete %al", "movzbq %al,%rax", f"movq %rax,{out}")
            else:
                offset=self.types[self.type_of(source)].get("payloadOffset",8)
                self.emit(f"jne {self.trap}", f"leaq {slot + offset}(%rbp),%rsi", f"leaq {out},%rdi")
                self.copy(self.words(payload))
        elif op == "call":
            self.call(args[0], args[1:], dest)
        elif op in ("read", "eof"):
            self.emit("call aura_r11_" + op, f"movq %rax,{out}")
        elif op == "len":
            self.address(args[0], "%rdi")
            self.emit("movq 8(%rdi),%rax", f"movq %rax,{out}")
        elif op == "reserve":
            vec, count = args
            slot = self.value(count)
            typ = self.address(vec, "%rdi")
            width = self.words(self.types[typ]["element"]) * 8
            self.emit(f"movq ${width},%rsi", f"movq {slot}(%rbp),%rdx", "call aura_r11_reserve", f"movq %rax,{out}")
        elif op == "get":
            vec, index = args
            slot = self.value(index)
            width = self.element_address(vec, slot, "%rsi")
            self.emit(f"leaq {out},%rdi")
            self.copy(width)
        elif op in ("and", "or"):
            done = self.label()
            self.evaluate(args[0], dest)
            self.emit(f"cmpq $0,{out}", ("je " if op == "and" else "jne ") + done)
            self.evaluate(args[1], dest)
            self.emit(done + ":")
        elif op == "not":
            self.evaluate(args[0], dest)
            self.emit(f"xorq $1,{out}")
        else:
            self.binary(op, args, dest)

    def binary(self, op, args, dest):
        a = self.value(args[0])
        b = self.value(args[1])
        narrow = self.type_of(args[0]) == "U32"
        suffix, lhs, rhs, high = ("l", "%eax", "%ecx", "%edx") if narrow else ("q", "%rax", "%rcx", "%rdx")
        self.emit(f"movq {a}(%rbp),%rax", f"movq {b}(%rbp),%rcx")
        conditions = {"==":"e", "!=":"ne", "<":"b", "<=":"be", ">":"a", ">=":"ae"}
        if op in conditions:
            self.emit("cmpq %rcx,%rax", "set" + conditions[op] + " %al", "movzbq %al,%rax")
        elif op in ("+", "-", "*", "mul.ok", "add.ok"):
            if op in ("*", "mul.ok"):
                self.emit(f"mul{suffix} {rhs}")
            else:
                self.emit(f"{'sub' if op == '-' else 'add'}{suffix} {rhs},{lhs}")
            if op.endswith(".ok"):
                self.emit("setnc %al", "movzbq %al,%rax")
            else:
                self.emit(f"jc {self.trap}")
        elif op in ("/", "%"):
            self.emit(f"test{suffix} {rhs},{rhs}", f"jz {self.trap}", "xorl %edx,%edx", f"div{suffix} {rhs}")
            if op == "%":
                self.emit(f"mov{suffix} {high},{lhs}")
        elif op == "xor":
            self.emit(f"xor{suffix} {rhs},{lhs}")
        elif op in ("shl","shr"):
            self.emit(f"cmpq ${32 if narrow else 64},%rcx", f"jae {self.trap}")
            if op == "shl":
                self.emit(f"mov{suffix} {lhs},{high}", f"shl{suffix} %cl,{lhs}",
                          "movq %rax,%r8", f"shr{suffix} %cl,{lhs}", f"cmp{suffix} {high},{lhs}",
                          f"jne {self.trap}", "movq %r8,%rax")
            else:
                self.emit(f"shr{suffix} %cl,{lhs}")
        else:
            raise ValueError(f"unknown structured binary operation {op!r}")
        self.emit(f"movq %rax,{dest}(%rbp)")

    def call(self, callee, args, dest):
        params = self.functions[callee]["params"]
        argv = self.slot(max(1, len(params)))
        sources=[]
        for i, (param, expr) in enumerate(zip(params, args, strict=True)):
            if len(param) == 3:
                self.address(expr, "%rax")
                sources.append(None)
            else:
                arg = self.value(expr)
                self.emit(f"leaq {arg}(%rbp),%rax")
                sources.append(arg)
            self.emit(f"movq %rax,{argv + i * 8}(%rbp)")
        if hasattr(self,"call_frames"):
            self.call_frames[self.owner["id"]]=[dest,argv,sources]
        self.emit(f"leaq {dest}(%rbp),%rdi", f"leaq {argv}(%rbp),%rsi", "call " + asm_name(callee))

    def element_address(self, vec, index, reg):
        typ = self.address(vec, reg)
        width = self.words(self.types[typ]["element"])
        self.emit(f"movq {index}(%rbp),%rax", f"cmpq 8({reg}),%rax", f"jae {self.trap}",
                  f"imulq ${width * 8},%rax", f"addq ({reg}),%rax", f"movq %rax,{reg}")
        return width

    def statements(self, body):
        for stmt in body:
            saved = self.depth
            self.statement(stmt)
            self.depth = saved

    def statement(self, stmt):
        op, *args = stmt
        if op == "set":
            target, expr = args
            slot = self.value(expr)
            typ = self.address(target, "%rdi")
            self.emit(f"leaq {slot}(%rbp),%rsi")
            self.copy(self.words(typ))
        elif op == "put":
            vec, index, expr = args
            idx = self.value(index)
            val = self.value(expr)
            width = self.element_address(vec, idx, "%rdi")
            self.emit(f"leaq {val}(%rbp),%rsi")
            self.copy(width)
        elif op in ("push","pop"):
            vec = args[0]
            val = self.value(args[1]) if op == "push" else None
            typ = self.address(vec, "%rdx")
            if op == "push":
                width = self.words(self.types[typ]["element"])
                self.emit("movq 8(%rdx),%rax", "cmpq 16(%rdx),%rax", f"jae {self.trap}",
                          f"imulq ${width * 8},%rax", "addq (%rdx),%rax", "movq %rax,%rdi", f"leaq {val}(%rbp),%rsi")
                self.copy(width)
                self.emit("incq 8(%rdx)")
            else:
                self.emit("cmpq $0,8(%rdx)", f"je {self.trap}", "decq 8(%rdx)")
        elif op in ("if","while"):
            start, alternate, done = self.label(), self.label(), self.label()
            self.emit(start + ":")
            cond = self.value(args[0])
            self.emit(f"cmpq $0,{cond}(%rbp)", f"je {alternate}")
            self.statements(args[1])
            if op == "while":
                self.emit(f"jmp {start}", alternate + ":")
            else:
                self.emit(f"jmp {done}", alternate + ":")
                self.statements(args[2])
                self.emit(done + ":")
        elif op == "return":
            if args:
                val = self.value(args[0])
                self.emit(f"leaq {val}(%rbp),%rsi", f"movq {self.result}(%rbp),%rdi")
                self.copy(self.words(self.fn["result"]))
            else:
                self.emit(f"movq {self.result}(%rbp),%rax", "movq $0,(%rax)")
            self.emit(f"jmp {self.end}")
        elif op == "write":
            val = self.value(args[0])
            self.emit(f"movq {val}(%rbp),%rdi", "call aura_r11_write")
        elif op == "do":
            self.value(args[0])
        else:
            raise ValueError(f"unknown structured statement {op!r}")

    def drop_at(self, typ, slot):
        desc = self.types[typ]
        if desc["kind"] == "vec":
            width = self.words(desc["element"]) * 8
            self.emit(f"leaq {slot}(%rbp),%rdi", f"movq ${width},%rsi", "call aura_r11_drop")
        elif desc["kind"] == "record":
            parts = []
            for field, member in desc["fields"]:
                parts.append((member, slot + self.field(typ, field)[1]))
            for member, addr in reversed(parts):
                self.drop_at(member, addr)

    def drop_parameters(self):
        """The original structured ABI accepts owners only by lexical borrow."""

    def assembly(self):
        self.emit(f"movq %rdi,{self.result}(%rbp)")
        for i, (name, *_rest) in enumerate(self.fn["params"]):
            self.emit(f"movq {i * 8}(%rsi),%rax", f"movq %rax,{self.places[name][1]}(%rbp)")
        for name, typ in self.fn["locals"]:
            self.zero(self.places[name][1], self.words(typ))
        self.statements(self.fn["body"])
        self.emit(f"jmp {self.trap}", self.end + ":")
        for name, typ in reversed(self.fn["locals"]):
            self.drop_at(typ, self.places[name][1])
        self.drop_parameters()
        self.emit("leave", "ret", self.trap + ":", "movl $70,%edi", "call aura_r11_stop", "ud2")
        name = asm_name(self.fn["id"])
        frame = rounded(self.high, 16)
        return [".text", f".globl {name}", f".type {name},@function", name + ":", "pushq %rbp",
                "movq %rsp,%rbp", f"subq ${frame},%rsp", *self.lines, f".size {name},.-{name}"]


def encode(plan, trace=None, scalar_mir=None):
    entry = asm_name(plan["entry"])
    exit_status = ["call aura_region_finished", "testl %eax,%eax", "cmovzl (%rsp),%eax", "movl %eax,%edi"] if plan.get("regionModel") else ["movl (%rsp),%edi"]
    if plan.get("machineModel"):
        import machine_ops
        if "aura_machine_finished" in machine_ops.symbols(plan):
            exit_status[1:1]=["testl %eax,%eax","jnz .Laura_root_status","call aura_machine_finished",".Laura_root_status:"]
    startup = [".section .text.start,\"ax\",@progbits", ".globl _start", ".type _start,@function",
               "_start:", "andq $-16,%rsp", "subq $16,%rsp", "movq %rsp,%rdi", "xorl %esi,%esi",
               "call " + entry, *exit_status, "call aura_r11_stop", "ud2", ".size _start,.-_start"]
    if plan.get("machineModel"):
        from machine_startup import entry as machine_entry
        startup=machine_entry(plan,startup)
    if plan.get("executionModel"):
        from execution_link import main_entry
        startup = main_entry(entry,exit_status)
    lines = list(startup)
    emitter = Function
    if plan.get("executionModel"):
        from execution_profile import ExecutionFunction
        emitter = ExecutionFunction
    elif plan.get("machineModel"):
        from machine_profile import MachineFunction
        emitter = MachineFunction
    elif plan.get("regionModel"):
        from region_backend import RegionFunction
        emitter = RegionFunction
    elif plan.get("dataModel"):
        from data_ownership_backend import DataOwnedFunction
        emitter = DataOwnedFunction
    if trace is not None:
        from consistency_trace import TracedEmitter
        emitter = type("Checked" + emitter.__name__, (TracedEmitter, emitter), {})
    functions = {fn["id"]: fn for fn in plan["functions"]}
    if len(functions) != len(plan["functions"]):
        raise ValueError("duplicate function ID in admitted plan")
    for fn in plan["functions"]:
        function = emitter(plan, fn, functions)
        if scalar_mir is not None:
            function.scalar_instructions=scalar_mir["operations"]
        machine = function.assembly()
        if trace is not None:
            trace[fn["id"]] = function.trace(len(lines), machine)
        lines.extend(machine)
    lines.append(".section .note.GNU-stack,\"\",@progbits")
    return ("\n".join(lines) + "\n").encode("ascii")


def verify_calls(plan, obj):
    """Compare application call sites from admitted bodies to relocated CALL instructions."""
    symbols = {asm_name(fn["id"]):fn["id"] for fn in plan["functions"]}
    platform = {"aura_r11_" + op for op in ("reserve","drop","stop","read","write","eof")}
    if plan.get("regionModel"):
        from region_platform import PLATFORM_SYMBOLS
        platform.difference_update({"aura_r11_reserve","aura_r11_drop"})
        platform.update(PLATFORM_SYMBOLS)
    if plan.get("machineModel"):
        import machine_abi_backend, machine_ops, machine_startup
        platform.update(machine_abi_backend.symbols(plan),machine_ops.symbols(plan),machine_startup.symbols(plan["startup"]))
        platform.update(("aura_machine_file_io","aura_machine_protect","aura_machine_access"))
    static_cells = set()
    if plan.get("executionModel"):
        from execution_profile import symbols as execution_symbols
        from execution_ownership_backend import endpoint, payload
        platform.update(execution_symbols(plan))
        static_cells.update(endpoint(k) for k in (*plan["executionChannels"], *plan["executionMutexes"]))
        static_cells.update(payload(k) for k in plan["executionMutexes"])
    external = {s.name for s in obj.by_name.values() if s.section == "UND"}
    if not external <= platform:
        raise ValueError(f"unadmitted platform calls: {external - platform}")
    expected_symbols = set(symbols) | {"main" if plan.get("executionModel") else "_start"}
    if plan.get("machineModel") and plan["startup"]:
        expected_symbols.add(plan["startup"]["symbol"])
    functions = {s.name for s in obj.by_name.values() if s.kind == 2 and s.section != "UND"}
    if functions != expected_symbols:
        raise ValueError("native function set differs from admitted definitions")

    def source_calls(tree):
        if isinstance(tree, list):
            if tree and tree[0] == "call":
                yield tree[1]
            for item in tree:
                yield from source_calls(item)

    summary = {}
    for fn in plan["functions"]:
        name = fn["id"]
        sym = obj.by_name[asm_name(name)]
        targets = Counter()
        for site in obj.relocs:
            offset = site["offset"]
            if site["section"] != sym.section or not sym.address <= offset < sym.address + sym.size:
                continue
            if site["symbol"] in static_cells and site["kind"] == "R_X86_64_PC32":
                instruction = obj.data(sym.section)[max(0, offset-3):offset]
                if instruction in (b"\x48\x8d\x3d", b"\x48\x8d\x05"):
                    continue
            if not offset or obj.data(sym.section)[offset-1] != 0xe8:
                raise ValueError(f"invalid call site in {name}")
            callee = site["symbol"]
            if callee in symbols:
                targets[symbols[callee]] += 1
        if targets != Counter(source_calls(fn["body"])):
            raise ValueError(f"native calls differ from admitted calls in {name}")
        summary[name] = {"bytes":sym.size, "calls":dict(sorted(targets.items()))}
    return summary


def compile_native(plan, work, provider_path=None, *, sir=None):
    """Assemble admitted native bodies and verify their linked bytes and relocations."""
    work = Path(work).resolve()
    asm = work / "structured.s"
    app = work / "structured.o"
    runtime = work / "structured-runtime.o"
    program = work / "structured-program"
    source = RUNTIME / "structured.c"
    script = HERE / "allocation.ld"
    trace = {} if sir is not None else None
    scalar_mir=None
    scalar_stages=[]
    if plan.get("scalarFP"):
        from scalar_fp import lower
        from publication import canonical
        oir,scalar_mir=lower(sir)
        for name,stage in (("scalar-oir.json",oir),("scalar-mir.json",scalar_mir)):
            path=work/name
            path.write_bytes(canonical(stage))
            scalar_stages.append(path)
    asm.write_bytes(encode(plan,trace,scalar_mir))
    tools = {name:Path(shutil.which(name)).resolve(strict=True) for name in ("as","cc","ld","nm")}
    command([tools["as"],"--64",asm,"-o",app],work)
    command([tools["cc"],*CC_FLAGS,source,"-o",runtime],work)
    objects = [app, runtime]
    sources = [source, script]
    machine_receipt = {}
    generated = [asm,*scalar_stages]
    if plan.get("regionModel"):
        provider = RUNTIME / "regions.c"
        if plan.get("machineModel"):
            sources.append(provider)
            provider = RUNTIME / "machine_regions.c"
        if plan.get("executionModel"):
            sources.append(provider)
            provider = RUNTIME / "execution_regions.c"
        region_object = work / "regions.o"
        command([tools["cc"],*CC_FLAGS,provider,"-o",region_object],work)
        objects.append(region_object)
        sources.extend([provider, RUNTIME / "regions.h"])
    if plan.get("machineModel"):
        import machine_abi_backend, machine_ops, machine_startup
        if plan["startup"]:
            startup_s = work/"startup.s"
            startup_o = work/"startup.o"
            startup_s.write_bytes(machine_startup.assembly(plan["startup"]))
            command([tools["as"],"--64",startup_s,"-o",startup_o],work)
            objects.append(startup_o)
            generated.append(startup_s)
        for extra_objects,extra_sources,details in (
                machine_abi_backend.objects(plan,work,tools,provider_path),
                machine_ops.objects(plan,work,tools)):
            objects.extend(extra_objects)
            for path in extra_sources:
                if path.parent == work:
                    generated.append(path)
                else:
                    sources.append(path)
            machine_receipt.update(details)
    entry = asm_name(plan["entry"])
    obj = elf.File(app.read_bytes(),1)
    calls = verify_calls(plan,obj)
    flags = LD_FLAGS
    if plan.get("executionModel"):
        from execution_link import link
        sources.remove(script)
        validation,flags = link(plan,work,tools,program,app,obj,objects,sources,generated,machine_receipt)
    else:
        command([tools["ld"],*LD_FLAGS,"-T",script,*objects,"-o",program],work)
        validation = inspect_image(program,tools["nm"],{app.name:obj},{},entry)
    receipt = {**machine_receipt,"format":"AURA.Core1.StructuredLink/1","entry":entry,"validation":validation,
               "functions":calls,
               "artifactHash":file_hash(program),"sources":{p.name:file_hash(p) for p in sources},
               "objectHashes":{p.name:file_hash(p) for p in objects},"ccFlags":CC_FLAGS,"ldFlags":flags,
               "tools":{name:{"hash":file_hash(path),"version":command([path,"--version"],work).splitlines()[0]}
                        for name,path in tools.items()}}
    if sir is not None:
        from consistency_native import attest
        paths, report = attest(work, plan, sir, program, trace)
        generated.extend(paths)
        receipt["consistency"] = report
        receipt["linkOrder"] = [path.name for path in objects]
    return program, receipt, {p.name:p for p in [*generated,*objects]}
