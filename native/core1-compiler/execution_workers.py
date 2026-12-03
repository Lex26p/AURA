"""Admit Linux workers, wait notifications and immutable group input for R15."""
from structured_semantic import demand
from structured_backend import asm_name


# Each scalar uses the internal U64 result slot, including Unit zero.
OPS = {
    "group.epoch": (0, "U64"), "group.wait": (1, "Unit"), "group.notify": (0, "Unit"),
    "snapshot.open": (1, "Bool"), "snapshot.set": (2, "Unit"), "snapshot.seal": (0, "Unit"),
    "snapshot.get": (1, "U64"), "snapshot.close": (0, "Unit"),
    "worker.cpu": (0, "U64"), "worker.trace": (2, "Unit"),
}


def operator(body, op, args):
    if op == "workers.run":
        demand(len(args) == 2 and isinstance(args[1], str), "WorkerSignature", args)
        target = args[1]
        f = body.p.function(target)
        demand(len(f["params"]) == 1 and f["params"][0][1:] == ["U64"] and f["result"] == "U64"
               and not f.get("typeParams") and not f.get("witnessParams"), "WorkerSignature", target)
        return [op, body.expr(args[0], "U64"), target], "U64"
    if op not in OPS:
        return None
    count, result = OPS[op]
    demand(len(args) == count, "WorkerOperand", op)
    return [op, *[body.expr(a, "U64") for a in args]], result


def symbol(op):
    return "aura_exec_" + op.replace(".", "_")


def bind(target):
    return "aura_exec_workers_" + target.encode().hex()


def emit(fn, expr, dest):
    op, *args = expr
    if op not in OPS and op != "workers.run":
        return False
    if op == "workers.run":
        target = bind(args.pop())
    else:
        target = symbol(op)
    values = [fn.value(arg) for arg in args]
    for pos, reg in zip(values, ("%rdi", "%rsi")):
        fn.emit(f"movq {pos}(%rbp),{reg}")
    fn.emit("call " + target, f"movq %rax,{dest}(%rbp)")
    return True


def worker_roots(plan):
    def scan(tree):
        if isinstance(tree, list):
            if tree[:1] == ["workers.run"]:
                yield tree[2]
            for child in tree:
                yield from scan(child)
    return sorted({name for fn in plan["functions"] for name in scan(fn["body"])})


def symbols(plan):
    return {symbol(op) for op in OPS} | {bind(target) for target in worker_roots(plan)}


def objects(plan, work, tools):
    from allocation_link import RUNTIME, command
    source = RUNTIME / "execution_workers.c"
    obj = work / "execution-workers.o"
    flags = ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-pie", "-pthread", "-c"]
    command([tools["cc"], *flags, source, "-o", obj], work)
    package, sources = [obj], [source]
    targets = worker_roots(plan)
    if targets:
        path, shim = work / "execution-workers.s", work / "execution-worker-bindings.o"
        asm = [".text"]
        for target in targets:
            label = bind(target)
            asm += [".globl " + label, ".type " + label + ",@function", label + ":",
                    "leaq " + asm_name(target) + "(%rip),%rsi", "jmp aura_exec_run",
                    f".size {label},.-{label}"]
        asm += ['.section .note.GNU-stack,"",@progbits', ""]
        path.write_text("\n".join(asm), encoding="ascii")
        command([tools["as"], "--64", path, "-o", shim], work)
        package.append(shim)
        sources.append(path)
    return package, sources, {"workerBindings": targets, "workerCCFlags": flags}
