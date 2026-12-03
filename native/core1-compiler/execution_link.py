"""Link a structured application into the existing hosted Linux pthread ABI."""
from pathlib import Path

import execution_atomics
import execution_ownership
import execution_workers
from allocation_link import CC_FLAGS, RUNTIME, checked, command
from publication import file_hash
from structured_backend import asm_name
from task_link import hosted_image, LINK_FLAGS


def main_entry(entry, exit_status):
    # CRT initializes pthread/TLS before entering main. The AURA entry returns
    # its result through a private destination; cleanup errors take precedence.
    return [".text", ".globl main", ".type main,@function", "main:",
            "pushq %rbp", "movq %rsp,%rbp", "subq $16,%rsp",
            "call aura_exec_owner_start", "movq $0,(%rsp)", "movq %rsp,%rdi",
            "xorl %esi,%esi", "call " + entry, "call aura_exec_snapshot_close",
            "call aura_exec_owner_finish",
            "testl %eax,%eax", "jnz .Lexec_exit", *exit_status[:-1],
            ".Lexec_exit:", "leave", "ret", ".size main,.-main"]


def link(plan, work, tools, program, app, obj, objects, sources, generated, receipt):
    for extension in (execution_atomics, execution_workers):
        extra, inputs, details = extension.objects(plan, work, tools)
        objects.extend(extra)
        for path in inputs:
            (generated if path.parent == work else sources).append(path)
        receipt.update(details)
    source = RUNTIME / "execution_ownership.c"
    provider = work / "execution-ownership.o"
    command([tools["cc"], *CC_FLAGS, "-pthread", source, "-o", provider], work)
    sources.append(source)
    storage = work / "execution-storage.s"
    storage.write_bytes(execution_ownership.assembly(plan))
    definitions = work / "execution-storage.o"
    command([tools["as"], "--64", storage, "-o", definitions], work)
    generated.append(storage)
    objects.extend([provider, definitions])
    trace = command([tools["cc"], *LINK_FLAGS, "-Wl,-t", *objects, "-o", program], work)
    host = {}
    for line in trace.splitlines():
        path = Path(line.strip())
        if path.is_absolute() and path.is_file() and not path.is_relative_to(work):
            host[path.name] = file_hash(path)
    checked("libc.a" in host and "crt1.o" in host, "missing hosted link inputs")
    receipt["hostedInputs"] = host
    entry = asm_name(plan["entry"])
    callbacks = sorted(asm_name(t) for t in set(execution_workers.worker_roots(plan)))
    platform = ("aura_exec_owner_start", "aura_exec_owner_finish")
    if callbacks:
        platform += ("pthread_create", "pthread_join")
    validation = hosted_image(program, tools["nm"], {app.name: obj}, {}, entry, callbacks, platform=platform)
    return validation, LINK_FLAGS
