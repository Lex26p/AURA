"""Publish canonical Core0 sources and link their accepted machine code as a native component."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from native.frontend import source
from w2.tests import programs as c


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def publish(directory):
    from native.frontend import cj1_source, schema_source, resolve_source, storage_source
    source._keys.clear()
    definitions = source.helpers()
    definitions += cj1_source.definitions() + schema_source.definitions() + resolve_source.definitions() + storage_source.definitions()
    tables = schema_source.table_words()
    literals = [value.hex() for value in resolve_source.LITERALS]
    entry = c.linear("run", [], "U8", [], c.ret({"u8":0}))
    package = c.one("nativeFrontend", [entry, *definitions])
    raw = c.cj1.encode(package)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "frontend.cj1").write_bytes(raw)
    data = {"vocabulary":source.vocabulary(), "schema":tables, "hashLiterals":literals}
    (directory / "tables.json").write_bytes(c.cj1.wire(data))
    return directory / "frontend.cj1"


# Each unit has its actual Core0 callees. Distinct ProjectIDs give shared helpers
# distinct machine symbols. No placeholder body is compiled or linked.
UNITS = {
    "Decoder": ("decode",),
    "Model": ("schema","storePick","storeLocks"),
    "Modules": ("resolve",),
    "References": ("validateBodies",),
    "Integrity": ("prepareProof","compareProof"),
}


def unit_source(defs, unit, entries):
    wanted = set()
    pending = list(entries)
    while pending:
        name = pending.pop()
        if name in wanted:
            continue
        wanted.add(name)
        for block in defs[name]["body"]["blocks"]:
            for op in block["operations"]:
                if op["op"] == "call":
                    pending.append(op["args"][0]["local"])
    return c.cj1.encode(c.one("nativeFrontend"+unit,[defs["run"],*(defs[n] for n in sorted(wanted))]))


def compile_unit(task):
    from w5.driver import build
    unit, folder, raw, entries = task
    folder.mkdir(parents=True,exist_ok=True)
    project = folder/"unit.cj1"
    project.write_bytes(raw)
    manifest = build(project, folder/"hosted",keep_intermediates=True)
    intermediates = folder/"hosted.build"
    model = json.loads((intermediates/"module.mir").read_bytes())
    symbols = {f["id"][-1]:f["symbol"] for f in model["functions"]}
    selected = {entry:symbols[entry] for entry in entries}
    if any(not re.fullmatch(r"aura_f_[0-9a-f_]+", s) for s in selected.values()):
        raise ValueError("unexpected component symbol")
    objects = {}
    for name in manifest["units"]:
        obj = intermediates/(name+".o")
        fingerprint = sha(obj.read_bytes())
        if fingerprint != manifest["objects"][obj.name]:
            raise ValueError("object differs from W5 manifest")
        objects[obj.name] = fingerprint
    print(unit,manifest["buildID"],flush=True)
    return unit, {"source":sha(raw),"revision":manifest["revision"],"buildID":manifest["buildID"],
                  "objects":objects,"symbols":selected}


def link_units(project, directory):
    package = json.loads(project.read_bytes())
    defs = {f["id"]:f for f in package["modules"][0]["definitions"]}
    tasks = [(name,directory/name,unit_source(defs,name,entries),entries) for name,entries in UNITS.items()]
    with ProcessPoolExecutor(max_workers=2) as pool:
        units = dict(pool.map(compile_unit,tasks))
    objects = [directory/unit/"hosted.build"/name for unit, receipt in units.items() for name in receipt["objects"]]
    image = directory/"frontend.so"
    subprocess.run(["ld","-shared","-Bsymbolic","-z","defs","-z","noexecstack","--build-id=none",
                    "-o",image,*objects],check=True)
    receipt = {"format":"AURA.NativeFrontend/1","source":sha(project.read_bytes()),
               "tables":sha((project.parent/"tables.json").read_bytes()),
               "buildID":sha(b"aura:native-frontend:1\0"+c.cj1.wire(units)),
               "revision":package["revisionID"],"image":sha(image.read_bytes()),"units":units,
               "symbols":{name:s for row in units.values() for name,s in row["symbols"].items()},
               "normativeSchema":sha((ROOT/"schemas/core0.json").read_bytes()),
               "target":"linux-x64/1","abi":"linux-sysv-amd64.aura/1","smokeOnly":False}
    (directory/"component.json").write_bytes(c.cj1.wire(receipt))
    return receipt


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--publish", action="store_true")
    args = ap.parse_args()
    directory = args.output.resolve()
    project = publish(directory)
    print(project, project.stat().st_size, flush=True)
    if args.publish:
        return
    with tempfile.TemporaryDirectory(prefix="aura-front-build-") as t:
        work = Path(t)
        receipt = link_units(project,work)
        for name in ("component.json","frontend.so"):
            destination = directory / name
            tmp = destination.with_suffix(".partial")
            tmp.write_bytes((work/name).read_bytes())
            os.replace(tmp, destination)
    print(receipt["buildID"], receipt["image"], flush=True)


if __name__ == "__main__":
    main()
