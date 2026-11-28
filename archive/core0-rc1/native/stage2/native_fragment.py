"""Check and serialize the physical tail-call plan emitted by the native AURA planner."""
from copy import deepcopy
from graphlib import TopologicalSorter

from native.semantic.build import make_module
from w5.support import check, sha, wire


def mappings(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from mappings(child)
    elif isinstance(value, list):
        for child in value:
            yield from mappings(child)


def admitted(projects, parent, row):
    group, pid, owner, raw, exports, imports = parent
    name, helper, entry = row["definition"], row["helper"], row["entry"]
    check(row["status"] == "Accepted" and row["operation"] == "TAIL_CALL_RETURN" and
          row["validationID"] == sha(wire({k: v for k, v in row.items() if k != "validationID"})) and
          row["producer"]["generation"] == 1 and row["producer"]["compilerVersion"] == "Stage1/W8.10",
          "InvalidFragment", "native planner receipt")
    check((group, owner, name, helper, exports) == ("backend", "impl", "bpErrorTag", "bpErrorTagTail", ["bpErrorTag"]),
          "InvalidFragment", "registered single definition")
    definitions = {f["id"]: f for f in projects[group][1]["modules"][0]["definitions"]}
    source = definitions[name]
    check(helper not in definitions and source["name"] == name and row["definitionHash"] == sha(wire(source))
          and make_module([source], definitions, pid) == (raw, imports), "SnapshotMismatch", "entire original definition")
    body = source["body"]
    blocks = {b["id"]: b for b in body["blocks"]}
    prefix, suffix = set(row["prefix"]), set(row["suffix"])
    check(len(prefix) == len(row["prefix"]) and len(suffix) == len(row["suffix"]) and
          prefix.isdisjoint(suffix) and prefix | suffix == blocks.keys() and
          body["entry"] in prefix and entry in suffix and not blocks[entry]["parameters"],
          "InvalidFragment", "partition all source blocks with a parameter-free suffix entry")

    edges = {}
    cross = []
    for label, block in blocks.items():
        term = block["terminator"]
        check(term["op"] in ("br", "condbr", "return"), "InvalidFragment", "unregistered CFG terminator")
        dests = [edge for edge in mappings(term["args"]) if "target" in edge]
        edges[label] = {e["target"] for e in dests}
        check(edges[label] <= blocks.keys() and bool(dests) == (term["op"] != "return"),
              "InvalidFragment", "dangling or non-returning source exit")
        for edge in dests:
            dest = edge["target"]
            if label in prefix and dest in suffix:
                check(dest == entry and edge["args"] == [], "InvalidFragment", "other entry into the suffix")
                cross.append([label, term["id"], entry])
            if label in suffix:
                check(dest in suffix, "InvalidFragment", "suffix returns control to prefix")
    seen, pending = set(), [entry]
    while pending:
        label = pending.pop()
        if label not in seen:
            seen.add(label)
            pending.extend(edges[label])
    check(cross and seen == suffix, "InvalidFragment", "every copied suffix block reachable from entry")
    tuple(TopologicalSorter({k: edges[k] for k in suffix}).static_order())

    params = [p["id"] for p in body["contract"]["parameters"]]
    check(row["forward"] == params == ["mem", "form", "tag"] and body["contract"]["result"] == "U32",
          "InvalidFragment", "original ordered ABI")
    for group_ids in (prefix, suffix):
        subset = [blocks[k] for k in group_ids]
        produced = {op["id"] for b in subset for op in b["operations"]}
        for ref in mappings(subset):
            check(("node" not in ref or ref["node"] in produced)
                  and ("block" not in ref or ref["block"] in group_ids)
                  and ("param" not in ref or "block" in ref or ref["param"] in params),
                  "InvalidFragment", "SSA value crosses physical function boundary")
    names = {v["id"] for v in mappings(body["blocks"]) if "id" in v}
    check(not names & {"auraTailCall", "auraTailReturn"}, "InvalidFragment", "fresh forwarding instructions")
    regions = [{"formal": r, "actual": r} for r in body["contract"]["regions"]]
    bridge = {"id": entry, "parameters": [], "operations": [
        {"id": "auraTailCall", "op": "call", "version": 1,
         "args": [{"local": helper}, regions, [{"param": p} for p in params]]}],
        "terminator": {"id": "auraTailReturn", "op": "return", "version": 1,
                       "args": [{"node": "auraTailCall", "slot": 0}]}}
    first, tail = deepcopy(source), deepcopy(source)
    first["body"]["blocks"] = [b for b in body["blocks"] if b["id"] in prefix] + [bridge]
    tail.update(id=helper, name=helper)
    tail["body"].update(entry=entry, blocks=[b for b in body["blocks"] if b["id"] in suffix])
    physical = {**definitions, name: first, helper: tail}
    tasks = []
    for f in (first, tail):
        package, required = make_module([f], physical, pid)
        tasks.append((group, pid, owner, package, [f["id"]], required))
    proof = {"kind": "AURA.CheckedTailCall/1", "plannerReceipt": row["validationID"],
             "sourceSnapshotID": row["sourceSnapshotID"], "parentSource": row["parentSource"],
             "definitionHash": sha(wire(source)), "definition": name, "helper": helper, "entry": entry,
             "prefixBlocks": len(prefix), "suffixBlocks": len(suffix), "entryEdges": sorted(cross),
             "returns": sorted(k for k in suffix if not edges[k]), "copiedBlocks": len(blocks),
             "forwardedParameters": params, "forwardedRegions": regions, "crossSSA": [],
             "bridge": bridge, "functionHashes": [sha(wire(f)) for f in (first, tail)],
             "physicalSources": [sha(task[3]) for task in tasks]}
    proof["proofID"] = sha(wire(proof))
    return tasks, [first, tail], proof


def compile_fragments(executable, snapshot_dir, out, ticket_path):
    from concurrent.futures import ThreadPoolExecutor
    from native.stage2.build import compile_unit, fixed
    from native.stage2.identity import compiler_release
    from w5.support import bounded, parse
    doc = parse(bounded(snapshot_dir / "snapshot.json"))
    row = parse(bounded(ticket_path))
    producer = compiler_release(executable)
    check(doc["snapshotID"] == sha(wire({k: v for k, v in doc.items() if k != "snapshotID"})) and
          doc["snapshotID"] == row["sourceSnapshotID"] and doc["compiler"] == producer == row["producer"],
          "SnapshotMismatch", "native planner producer and retained compiler inputs")
    group, pid, owner, name, original_exports, original_imports = doc["units"][76]
    source = bounded(snapshot_dir / ("source-" + group + ".cj1"))
    original = bounded(snapshot_dir / name)
    check(sha(source) == doc["files"]["source-" + group + ".cj1"] and
          sha(original) == row["parentSource"] == doc["files"][name],
          "SnapshotMismatch", "native plan parent bytes")
    component = parse(source)
    defs = {f["id"]: f for f in component["modules"][0]["definitions"]}
    check(row["definition"] in original_exports and
          make_module([defs[n] for n in original_exports], defs, pid) == (original, original_imports),
          "SnapshotMismatch", "complete parent source and contracts")
    raw, imports = make_module([defs[row["definition"]]], defs, pid)
    parent = (group, pid, owner, raw, [row["definition"]], imports)
    tasks, _, proof = admitted({group: (source, component)}, parent, row)
    paths = out / "refinements"
    paths.mkdir(parents=True, exist_ok=True)
    fixed(paths / "076-tail-proof.json", wire(proof))
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = []
        for ordinal, task in enumerate(tasks):
            index = 77_002_000 + ordinal
            child = paths / f"77001-{ordinal}.cj1"
            fixed(child, task[3])
            pending.append(pool.submit(compile_unit, index, task, out / "objects" / str(index),
                                       executable, producer, child, 21_600))
        return [f.result() for f in pending]


if __name__ == "__main__":
    import argparse
    from pathlib import Path
    cmd = argparse.ArgumentParser(description=__doc__)
    for flag in ("compiler", "snapshot", "output", "ticket"):
        cmd.add_argument("--" + flag, required=True, type=Path)
    options = cmd.parse_args()
    compile_fragments(options.compiler.resolve(), options.snapshot.resolve(), options.output.resolve(), options.ticket.resolve())
