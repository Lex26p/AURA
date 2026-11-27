"""Recheck the physical W4 stack bound across the final semantic ELF's module boundaries."""
import os
import subprocess

from w4.layout import FRAME_LIMIT, PATH_LIMIT, check_stack_paths


def linked_graph(image, symbols):
    """Verified W5 objects have a fixed RBP frame; resolve real calls by linked address."""
    env = dict(os.environ, LC_ALL="C")
    names = {symbol: name for name, symbol in symbols.items()}
    listing = subprocess.check_output(
        ["nm", "--dynamic", "--defined-only", "--print-size", "--format=posix", image], text=True, env=env)
    spans = []
    for line in listing.splitlines():
        fields = line.split()
        if fields[0] in names:
            if len(fields) != 4 or fields[1] != "T":
                raise ValueError(("incomplete implementation symbol", fields))
            address, length = (int(value, 16) for value in fields[2:])
            spans.append((address, address + length, names[fields[0]]))
    spans.sort()
    if not spans or len(spans) != len(symbols):
        raise ValueError("incomplete semantic .text")
    for index, (start, end, name) in enumerate(spans):
        if start >= end or (index and start < spans[index - 1][1]):
            raise ValueError(("overlapping implementation symbols", name))
    at_address = {start: name for start, _, name in spans}
    calls = {name: set() for name in symbols}
    prefix = {name: [] for name in symbols}
    index = 0
    command = ["objdump", "-d", "-j", ".text", "-M", "intel", "--no-show-raw-insn", image]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env=env) as proc:
        for line in proc.stdout:
            address, separator, instruction = line.partition(":\t")
            if not separator:
                continue
            pc = int(address, 16)
            while index < len(spans) and spans[index][1] <= pc:
                index += 1
            if index == len(spans) or pc < spans[index][0]:
                continue  # An unpublished synthetic module-build entry has no incoming edge.
            start, _, name = spans[index]
            if not prefix[name] and pc != start:
                raise ValueError(("missing implementation entry instruction", name))
            words = instruction.split()
            if len(prefix[name]) < 3:
                prefix[name].append(words[:2])
            if words[0] in ("call", "callq"):
                target = words[1] if len(words) >= 2 else ""
                if not target or any(ch not in "0123456789abcdef" for ch in target):
                    raise ValueError(("indirect physical call", name, instruction.strip()))
                dest = int(target, 16)
                if dest not in at_address:
                    raise ValueError(("unresolved physical call", name, instruction.strip()))
                calls[name].add(at_address[dest])
        if proc.wait():
            raise ValueError("could not disassemble linked semantic component")
    frames = {}
    for name, head in prefix.items():
        if len(head) != 3 or head[:2] != [["push", "rbp"], ["mov", "rbp,rsp"]]:
            raise ValueError(("unrecognized W4 prologue", name, head))
        op, operands = head[2]
        size = 0
        if op == "sub":
            register, amount = operands.split(",")
            if register != "rsp":
                raise ValueError(("unrecognized W4 stack allocation", name, head))
            size = int(amount, 0)
        if not 0 <= size <= FRAME_LIMIT or size % 16:
            raise ValueError(("out-of-profile W4 frame", name, size))
        frames[name] = size
    return frames, calls


def check_stack(image, symbols, dependencies):
    frames, calls = linked_graph(image, symbols)
    if calls != dependencies:
        different = sorted(name for name in set(calls) | set(dependencies)
                           if calls.get(name) != dependencies.get(name))
        raise ValueError(("linked .text and Core0 call targets differ", different))
    # W4 includes the return PC, saved RBP and the reserved outgoing area in every path.
    functions = [{"id": [name], "effects": {"callees": [[target] for target in sorted(targets)]}}
                 for name, targets in sorted(calls.items())]
    paths = check_stack_paths({"functions": functions}, {(name,): {"frameBytes": n} for name, n in frames.items()})
    def largest(names):
        return max(sorted(names), key=lambda n: paths[(n,)])
    path = [largest(calls)]
    while calls[path[-1]]:
        path.append(largest(calls[path[-1]]))
    return {"maxPathBytes": paths[(path[0],)], "limitBytes": PATH_LIMIT, "maxFrameBytes": max(frames.values()),
            "frameLimitBytes": FRAME_LIMIT, "path": path, "functions": len(frames),
            "callEdges": sum(len(targets) for targets in calls.values())}
