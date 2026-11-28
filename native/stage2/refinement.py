"""Bound a W5 projection by re-opening unchanged definitions from its pinned compiler source."""
import argparse
from pathlib import Path

from native.semantic.build import make_module
from native.stage1.project import graph
from w5.support import bounded, check, parse, sha, wire


SELECTOR = "balanced-definitions/1"


def split_unit(projects, task, selector=SELECTOR):
    """Bisect in declared order at the closest canonical source-byte midpoint."""
    group, project, owner, raw, exports, imports = task
    check(selector == SELECTOR and group in ("frontend", "semantic", "backend") and owner == "impl",
          "InvalidRefinement", "unregistered module projection")
    source = projects[group][1]
    check(source["project"]["id"] == project and len(exports) > 1,
          "IndivisibleUnit", {"project": project, "definitions": exports})
    definitions = {f["id"]: f for f in source["modules"][0]["definitions"]}
    selected = [definitions[name] for name in exports]
    check(len(set(exports)) == len(selected), "InvalidRefinement", "duplicate definition")
    check(make_module(selected, definitions, project) == (raw, imports),
          "SnapshotMismatch", "parent is not the pinned full-definition projection")
    sizes = [len(wire(f)) for f in selected]
    total = sum(sizes)
    pos = min(range(1, len(selected)), key=lambda n: abs(2 * sum(sizes[:n]) - total))
    calls = graph(list(definitions.values()))
    result = []
    for rows in (selected[:pos], selected[pos:]):
        names = [f["id"] for f in rows]
        child, required = make_module(rows, definitions, project)
        check(sorted(set().union(*(calls[n] for n in names)) - set(names)) == required,
              "InvalidRefinement", "missing cross-module contract")
        result.append((group, project, owner, child, names, required))
    return result


def materialize(snapshot_dir, output, index):
    from native.stage2.build import fixed
    doc = parse(bounded(snapshot_dir / "snapshot.json"))
    check(doc["snapshotID"] == sha(wire({k: v for k, v in doc.items() if k != "snapshotID"})),
          "SnapshotMismatch", "source snapshot identity")
    group, pid, owner, name, exports, imports = doc["units"][index]
    def captured(filename):
        check(Path(filename).name == filename, "SnapshotMismatch", "input name")
        data = bounded(snapshot_dir / filename)
        check(sha(data) == doc["files"][filename], "SnapshotMismatch", filename)
        return data
    raw = captured(name)
    component = captured(f"source-{group}.cj1")
    children = split_unit({group: (component, parse(component))}, (group, pid, owner, raw, exports, imports))
    output.mkdir(parents=True, exist_ok=True)
    result = []
    for ordinal, child in enumerate(children):
        path = output / f"{index:03d}-{ordinal}.cj1"
        fixed(path, child[3])
        result.append(((index + 1) * 1000 + ordinal, child, path))
    return doc, result


if __name__ == "__main__":
    from native.stage2.build import compile_unit
    from native.stage2.identity import compiler_release
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=int)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=21600)
    parser.add_argument("--part", type=int, choices=(0, 1))
    args = parser.parse_args()
    dest = args.output.resolve()
    exe = args.compiler.resolve()
    snapshot, jobs = materialize(args.snapshot.resolve(), dest / "refinements", args.index)
    producer = compiler_release(exe)
    check(snapshot["compiler"] == producer and producer["generation"] == 1, "ComparisonIdentity", "stage1 process")
    for ordinal, (index, child, path) in enumerate(jobs):
        if args.part is None or args.part == ordinal:
            print("Refinement", index, path, len(child[3]), child[4], flush=True)
            compile_unit(index, child, dest / "objects" / f"{index:03d}", exe, producer, path, args.timeout)
