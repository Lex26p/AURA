"""Compose the hosted execution contract with checked structured places."""
import execution_atomics as atomics
import execution_workers as workers
import execution_ownership as ownership
from machine_profile import MachineBody, MachineFunction
from structured_semantic import demand


def types():
    return {**atomics.types(), **ownership.types()}


def configure(program, model):
    for module in model["modules"]:
        demand("startup" not in module and "foreign" not in module,
               "HostedExecutionBoundary", module["id"])
    atomics.configure(program, model)
    ownership.configure(program, model)


class ExecutionBody(ownership.ExecutionOwnedBody, MachineBody):
    def operator(self, op, args):
        for extension in (atomics, workers):
            result = extension.operator(self, op, args)
            if result is not None:
                return result
        return super().operator(op, args)

    def call_effects(self, expr):
        return [*super().call_effects(expr), *atomics.mutations(expr)]


class ExecutionFunction(ownership.ExecutionOwnedFunction, MachineFunction):
    def expression(self, expr, dest):
        if isinstance(expr, list) and expr and isinstance(expr[0], str):
            if atomics.emit(self, expr, dest) or workers.emit(self, expr, dest):
                return
        return super().expression(expr, dest)


def operations(tree):
    if isinstance(tree, list):
        if tree and isinstance(tree[0], str):
            yield tree
        for child in tree:
            yield from operations(child)


def finish(program, plan):
    plan.update(executionModel=1, atomics=program.atomics,
                executionChannels=program.execution_channels, executionMutexes=program.execution_mutexes)
    funcs = {f["id"]: f for f in plan["functions"]}
    # Check the transitive, specialized call graph. A private wrapper must not
    # turn a coordinator-only resource into a shared mutation or a blocking read.
    pending = list(workers.worker_roots(plan))
    reachable = set()
    while pending:
        target = pending.pop()
        if target in reachable:
            continue
        reachable.add(target)
        for expr in operations(funcs[target]["body"]):
            op = expr[0]
            if op == "call":
                pending.append(expr[1])
            coordinator = (op in {"workers.run", "read", "write", "eof", "fn.call", "resource.collect",
                                   "machine.device"}
                           or op.startswith(("static.", "region.", "file.", "raw.", "irq.", "dma.", "mmio.",
                                             "bank.", "link."))
                           or op.startswith("snapshot.") and op != "snapshot.get")
            if coordinator:
                from frontend import Diagnostic
                exc=Diagnostic("WorkerAffinity",[target,op],"semantic","frontend")
                fn=funcs[target]
                exc.context={"definition":fn["definition"],"operation":op}
                for row in fn["operations"]:
                    node=fn["body"]
                    for i in row["path"]:
                        node=node[i]
                    if node is expr:
                        exc.context.update(operation=row["sourceOp"],sourcePath=row["sourcePath"])
                        break
                raise exc
    plan["workerFunctions"] = sorted(reachable)


def symbols(plan):
    return set(atomics.symbols(plan)) | set(workers.symbols(plan)) | set(ownership.symbols(plan))
