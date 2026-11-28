"""Bounded frontend for Stage 0 compilation units, derived from the pinned W8.5 CJ1.

The application compiler keeps the registered small arena. This tool relocates
memory addressing operands in the existing native program, then compiles it
with W5. Scalar language limits, code points and non-address operands remain
verbatim. The optional larger arena belongs only to the compiler build.
"""
import argparse
from copy import deepcopy
import ctypes
from functools import partial
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from native.frontend import abi as f
from w1.wire import cj1
from w5.support import sha, wire

ROOT = Path(__file__).resolve().parents[2]
FRONT = ROOT/"native/frontend"
CAPACITY, NODES = 262144, 49152
# Byte chunks and row planes. All other tables keep their original extents,
# including module/function cardinalities and the depth and proof-span limits.
WINDOWS = [(f.RAW, f.CAPACITY, CAPACITY),(f.TEXT,f.CAPACITY,CAPACITY)]
WINDOWS += [(base,f.MAX_NODES,NODES) for base in (
    f.KIND,f.START,f.STOP,f.END,f.VALUE,f.TEXTSTART,f.TEXTLEN,
    66000,68048,f.TYPE_NODES,120000,126200)]


def address(old):
    return old + sum(new-size for start,size,new in WINDOWS if old>=start+size)


def slots():
    fields = {k:address(v) for k,v in vars(f).items() if k.isupper() and type(v) is int}
    fields.update(MISSING=f.MISSING,RAW=0,CAPACITY=CAPACITY,MAX_NODES=NODES)
    return SimpleNamespace(**fields)


def private(module):
    # Each class/function resolves the ABI through an isolated module namespace.
    spec = importlib.util.spec_from_file_location("native.frontend._stage0_"+module,FRONT/(module+".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses consult the module for type annotations
    spec.loader.exec_module(mod)
    return mod


def table_data(base):
    old = base["vocabulary"]
    count = (old[0]-f.VOCAB)//2
    keys = {}
    vocabulary = old[:]
    for i in range(count):
        p,n = old[2*i:2*i+2]
        keys[bytes(old[p-f.VOCAB:p-f.VOCAB+n]).decode()] = i
        vocabulary[2*i] = address(p)
    # Rules records include both pointers and numeric constraints. Use their
    # typed schema relocation generator and require full identity at its old base.
    table = private("schema_table")
    before = table.Rules(keys.__getitem__)
    if before.words != base["schema"]:
        raise ValueError("registered schema table differs from its relocation input")
    table.BASE, table.RULE_LIMIT = address(table.BASE), address(table.RULE_LIMIT)
    after = table.Rules(keys.__getitem__)
    if not all(x==y or y==address(x) for x,y in zip(before.words,after.words,strict=True)):
        raise ValueError("non-address change in schema table")
    return {**base,"schema":after.words,"vocabulary":vocabulary}


def relocate(pkg, tables):
    defs = deepcopy(pkg["modules"][0]["definitions"])
    # Exact typed roles in the registered source. In particular 2048 is also
    # a Unicode scalar threshold, and 65536 a decoder sentinel.
    extra_slots = {47109,47136,47200,66000,68048,94003,100040,100041,100171,
                   120000,122050,122051,124100,126200,128255,128256,128257,128258,128300}
    slot_numbers = {v for k,v in vars(f).items() if k.isupper() and type(v) is int and f.KIND<=v<f.WORDS}
    slot_numbers |= extra_slots | set(range(f.READER,f.READER+16)) | set(range(f.SELECTED,f.SELECTED+4))
    changed = 0
    def patch(fn, op, path, item):
        nonlocal changed
        if isinstance(item,list):
            for n,val in enumerate(item):
                patch(fn,op,(*path,n),val)
        elif isinstance(item,dict) and set(item)=={"u32"}:
            old = item["u32"]
            index = path == (1,) and op in ("array.read","array.write")
            base = path == (0,) and op == "u32.add.checked"
            # W8.5's shape program writes the root descriptor and compares two
            # literal descriptor addresses (the Project and Type schema rows).
            schema = (fn,op,path,old) in {
                ("schema","array.write",(2,),55000),("schemaObject","u32.eq",(1,),55008),
                ("schema","u32.eq",(1,),55304)}
            literal = (op == "call" and path == (2,1) and
                       f.CAPACITY<=old<f.CAPACITY+len(tables["hashLiterals"]))
            if (old in slot_numbers and (index or base)) or schema or literal:
                item["u32"] = address(old)
            elif old==f.CAPACITY and fn in ("decode","emitScalar","stringStep") and path==(1,) and op in ("u32.gt","u32.ge"):
                item["u32"] = CAPACITY
            elif old==f.MAX_NODES and fn in ("documentStep","schema") and path==(1,) and op in ("u32.ge","u32.le"):
                item["u32"] = NODES
            elif old in slot_numbers or old in (55008,55304):
                raise ValueError(("unclassified arena operand",fn,op,path,old))
            changed += old != item["u32"]
        elif isinstance(item,dict):
            for k,v in item.items():
                patch(fn,op,(*path,k),v)
    for row in defs:
        body = row["body"]
        for formal in body["contract"]["parameters"]:
            if formal["id"]=="mem":
                typ = formal["type"]["to"]
                if typ!={"array":f.WORDS,"element":"U32"}:
                    raise ValueError("unregistered frontend arena contract")
                typ["array"]=address(f.WORDS)
        for block in body["blocks"]:
            for op in [*block["operations"],block["terminator"]]:
                patch(row["id"],op["op"],(),op["args"])
    module = {**pkg["modules"][0],"definitions":defs}
    return cj1.package(pkg["project"],[module],change="stage0-frontend-capacity",parents=[pkg["revisionID"]]),changed


def derive():
    directory = ROOT/"evidence/bootstrap/w8.5"
    register = json.loads((ROOT/"manifests/native-frontend.json").read_bytes())
    receipt = (directory/"component.json").read_bytes()
    if sha(receipt)!=register["componentManifestSHA256"]:
        raise ValueError("unregistered source receipt")
    meta = json.loads(receipt)
    source, table = [(FRONT/name).read_bytes() for name in ("frontend.cj1","tables.json")]
    if (sha(source),sha(table))!=(meta["source"],meta["tables"]):
        raise ValueError("unregistered frontend source")
    base = json.loads(table)
    package,changed = relocate(json.loads(source),base)
    raw = cj1.encode(package)
    expanded = wire(table_data(base))
    identity = {"source":sha(source),"derived":sha(raw),"tables":sha(expanded),
                "words":address(f.WORDS),"bytes":CAPACITY,"tapeNodes":NODES,"relocatedOperands":changed}
    return package,raw,expanded,identity


def generate(out, _unused):
    package,raw,expanded,identity = derive()
    (out/"frontend.cj1").write_bytes(raw)
    (out/"tables.json").write_bytes(expanded)
    # Input to the existing sharded linker. It hashes this file as "tables".
    (out/"literals.json").write_bytes(expanded)
    (out/"profile.json").write_bytes(wire(identity))
    defs = [row for row in package["modules"][0]["definitions"] if row["id"]!="run"]
    return {"frontend":defs},{row["id"]:row for row in defs},raw


def build(out,jobs):
    from native.semantic.build import link
    link(out,generator=generate,jobs=jobs,pid="nativeFrontend",image_name="frontend",
         receipt_format="AURA.NativeFrontend/1")
    path = out/"component.json"
    info = json.loads(path.read_bytes())
    info.update(target="linux-x64/1",smokeOnly=False,normativeSchema=sha((ROOT/"schemas/core0.json").read_bytes()))
    path.write_bytes(wire(info))


def loader(directory):
    directory = Path(directory)
    _,raw,expanded,expected = derive()
    receipt = json.loads((directory/"component.json").read_bytes())
    if ((directory/"profile.json").read_bytes() != wire(expected)
            or receipt.get("partial") is not False
            or (receipt["source"],receipt["tables"]) != (sha(raw),sha(expanded))):
        raise ValueError("Stage 0 frontend address profile differs from its pinned source")
    engine, capture, api = [private(m) for m in ("engine","capture","api")]
    layout = slots()
    for mod in (engine,capture,api):
        for name,val in vars(layout).items():
            if name in vars(mod): setattr(mod,name,val)
    engine.tape = layout
    engine.Arena = ctypes.c_uint32 * layout.WORDS
    api.Image = partial(engine.Image,implementation_dir=directory)
    api.assemble, api.capture = capture.assemble, capture.capture
    def load(path,*,revision=None,store=None):
        with capture.select(path,revision=revision,store=store) as selected:
            return api.native(selected,{})
    return load


if __name__=="__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--jobs",type=int,default=3)
    parser.add_argument("--prepare",action="store_true")
    args=parser.parse_args()
    where=args.output.resolve()
    where.mkdir(parents=True,exist_ok=True)
    if args.prepare: generate(where,False)
    else: build(where,args.jobs)
