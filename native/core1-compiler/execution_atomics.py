"""Admission and x86-64 lowering of typed, process-shared atomic places."""
from data_layout import INTEGERS, describe
from frontend import array, name
from structured_semantic import demand


ALL_ORDERS = {"Relaxed", "Acquire", "Release", "AcquireRelease", "SequentiallyConsistent"}
LOAD_ORDERS = {"Relaxed", "Acquire", "SequentiallyConsistent"}
STORE_ORDERS = {"Relaxed", "Release", "SequentiallyConsistent"}
CAS_FAILURE = {
    "Relaxed": {"Relaxed"},
    "Acquire": {"Relaxed", "Acquire"},
    "Release": {"Relaxed"},
    "AcquireRelease": {"Relaxed", "Acquire"},
    "SequentiallyConsistent": LOAD_ORDERS,
}
BITWISE = {"fetchAnd": "and", "fetchOr": "or", "fetchXor": "xor"}
RMW = {"exchange", "fetchAdd", "fetchSub", *BITWISE}
SCALARS = {**INTEGERS, "Bool": (8, False)}
WIDTH = {
    8: ("b", "%al", "%cl", "%r8b", ".byte"),
    16: ("w", "%ax", "%cx", "%r8w", ".short"),
    32: ("l", "%eax", "%ecx", "%r8d", ".long"),
    64: ("q", "%rax", "%rcx", "%r8", ".quad"),
}


def compare_type(scalar):
    return "AtomicCompare" + scalar


def types():
    result = {}
    for scalar, (bits, _) in SCALARS.items():
        width = bits // 8
        result[compare_type(scalar)] = describe(
            "record", width * 2, width, True, representation="native",
            fields=[["observed", scalar], ["exchanged", "Bool"]], offsets=[0, width])
    return result


def configure(program, model):
    """A declaration owns one aligned stable place until process exit."""
    reserved = {"Atomic" + t for t in SCALARS}
    demand(not reserved.intersection(program.decls), "AtomicTypeReserved", sorted(reserved.intersection(program.decls)))
    atomics = {}
    for module in model["modules"]:
        for row in array(module.get("atomics", [])):
            demand(isinstance(row, list) and len(row) in (3, 4), "AtomicDeclaration", row)
            key = module["id"] + "." + name(row[0])
            demand(key not in atomics, "DuplicateAtomicPlace", key)
            atom_type, alignment = row[1:3]
            demand(isinstance(atom_type, str) and atom_type in reserved, "AtomicWidth", atom_type)
            scalar = atom_type[len("Atomic"):]
            bits, signed = SCALARS[scalar]
            demand(type(alignment) is int and alignment in (1, 2, 4, 8, 16, 32, 64)
                   and alignment >= bits // 8, "AtomicAlignment", row)
            demand(len(row) == 4 and row[3] is not None, "AtomicUninitialized", key)
            initial = row[3]
            if scalar == "Bool":
                valid = type(initial) is bool
            else:
                lower = -(1 << (bits - 1)) if signed else 0
                valid = type(initial) is int and lower <= initial < 1 << (bits - int(signed))
            demand(valid, "AtomicInitializer", row)
            atomics[key] = {"type": atom_type, "scalar": scalar, "align": alignment, "initial": initial}
    program.atomics = atomics


def mutations(expr):
    # Acquire loads also observe a value that can change between establishing a
    # loan and obtaining its dependent arguments. Treat them as unstable.
    if isinstance(expr, list) and len(expr) >= 2 and isinstance(expr[0], str) and expr[0].startswith("atomic."):
        return [("<atomic>",)]
    return []


def operator(body, op, args):
    if not op.startswith("atomic."):
        return None
    action = op[7:]
    demand(action in RMW or action in ("load", "store", "compareExchange"), "AtomicOperation", op)
    cas = action == "compareExchange"
    arity = 5 if cas else 2 if action == "load" else 3
    demand(len(args) == arity, "AtomicOperands", op)
    key, order = args[:2]
    demand(isinstance(key, str) and key in body.p.atomics, "UnknownAtomicPlace", key)
    orders = LOAD_ORDERS if action == "load" else STORE_ORDERS if action == "store" else ALL_ORDERS
    demand(isinstance(order, str) and order in orders, "AtomicOrder", [op, order])
    scalar = body.p.atomics[key]["scalar"]
    demand(scalar != "Bool" or action not in ("fetchAdd", "fetchSub"), "AtomicOperation", [op, scalar])
    if cas:
        failure = args[2]
        demand(isinstance(failure, str) and failure in CAS_FAILURE[order], "AtomicFailureOrder", [order, failure])
        values = [body.expr(arg, scalar) for arg in args[3:]]
        return [op, key, order, failure, *values], compare_type(scalar)
    values = [body.expr(arg, scalar) for arg in args[2:]]
    return [op, key, order, *values], "Unit" if action == "store" else scalar


def address_symbol(key):
    return "aura_execution_atomic_" + key.encode("ascii").hex()


def symbols(plan):
    return {address_symbol(key) for key in plan["atomics"]}


def objects(plan, work, tools):
    """Keep relocations to data outside the verified application CALL table."""
    if not plan["atomics"]:
        return [], [], {}
    from allocation_link import command
    lines = []
    for key, decl in sorted(plan["atomics"].items()):
        bits = plan["types"][decl["scalar"]]["size"] * 8
        getter = address_symbol(key)
        label = ".Latomic_" + key.encode("ascii").hex()
        lines.extend([".data", ".balign " + str(decl["align"]), label + ":",
                      WIDTH[bits][4] + " " + str(int(decl["initial"])),
                      ".text", ".globl " + getter, ".hidden " + getter, ".type " + getter + ",@function",
                      getter + ":", "leaq " + label + "(%rip),%rax", "ret", ".size " + getter + ",.-" + getter])
    source = work / "execution-atomics.s"
    obj = work / "execution-atomics.o"
    source.write_bytes(("\n".join([*lines, '.section .note.GNU-stack,"",@progbits', ""])).encode("ascii"))
    command([tools["as"], "--64", source, "-o", obj], work)
    return [obj], [source], {"atomicStorage": plan["atomics"]}


def emit(fn, expr, dest):
    if not isinstance(expr, list) or not isinstance(expr[0], str) or not expr[0].startswith("atomic."):
        return False
    op, key, order, *args = expr
    action = op[7:]
    scalar = fn.plan["atomics"][key]["scalar"]
    bits = fn.types[scalar]["size"] * 8
    suffix, acc, operand, candidate, _ = WIDTH[bits]
    cas = action == "compareExchange"
    slots = [fn.value(arg) for arg in (args[1:] if cas else args)]
    if cas:
        fn.zero(dest, fn.words(compare_type(scalar)))
    fn.emit("call " + address_symbol(key), "movq %rax,%rdx")
    if slots:
        fn.emit(f"mov{suffix} {slots[-1]}(%rbp),{operand}")
    if action == "load":
        fn.emit(f"mov{suffix} (%rdx),{acc}")
    elif action == "store":
        if order == "SequentiallyConsistent":
            fn.emit(f"xchg{suffix} {operand},(%rdx)")
        else:
            fn.emit(f"mov{suffix} {operand},(%rdx)")
        fn.emit(f"movb $0,{dest}(%rbp)")
        return True
    elif cas:
        fn.emit(f"mov{suffix} {slots[0]}(%rbp),{acc}", f"lock cmpxchg{suffix} {operand},(%rdx)",
                f"sete {dest + fn.field(compare_type(scalar),'exchanged')[1]}(%rbp)")
    elif action == "exchange":
        fn.emit(f"xchg{suffix} {operand},(%rdx)", f"mov{suffix} {operand},{acc}")
    elif action in ("fetchAdd", "fetchSub"):
        if action == "fetchSub":
            fn.emit(f"neg{suffix} {operand}")
        fn.emit(f"lock xadd{suffix} {operand},(%rdx)", f"mov{suffix} {operand},{acc}")
    else:
        retry = fn.label()
        fn.emit(f"mov{suffix} (%rdx),{acc}", retry + ":", f"mov{suffix} {acc},{candidate}",
                f"{BITWISE[action]}{suffix} {operand},{candidate}", f"lock cmpxchg{suffix} {candidate},(%rdx)",
                "jne " + retry)
    fn.store_rax(scalar, dest)
    return True
