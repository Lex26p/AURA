"""Measure the actual CC01 emitter dictionaries and CC02 format/hash reads."""
import argparse
import ast
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import tracemalloc
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
CODE = ROOT/"native/core1-compiler"
EVIDENCE = ROOT/"evidence/core1"
sys.path[:0] = [str(CODE), str(ROOT/"tools"), str(ROOT/"archive/core0-rc1")]

from consistency_gate import publish_verified
from frontend import Diagnostic
from publication import digest, file_hash, publish
import structured_backend
import structured_build


def emitter_case(bundle, client, work):
    prefix = client+"/program.build/"
    plan = json.loads(bundle.read(prefix+"semantic-plan.json"))
    mir = json.loads(bundle.read(prefix+"scalar-mir.json")) if plan.get("scalarFP") else None
    wanted = bundle.read(prefix+"structured.s")
    inputs = {f["id"] for f in plan["functions"]}
    indexes = {}
    calls = []
    assembly = structured_backend.Function.assembly

    def counted(emitter):
        # Hold the actual dictionaries to avoid interpreting id reuse as sharing.
        index = emitter.functions
        indexes[id(index)] = index
        calls.append(emitter.fn["id"])
        return assembly(emitter)

    with patch.object(structured_backend.Function, "assembly", counted):
        assert structured_backend.encode(plan, {}, mir) == wanted
    assert sorted(calls) == sorted(inputs)
    assert all(table.keys() == inputs for table in indexes.values())
    assert all(table[fn["id"]] is fn for table in indexes.values() for fn in plan["functions"])
    # Time an independent invocation with no dispatch instrumentation.
    start = perf_counter_ns()
    actual = structured_backend.encode(plan, {}, mir)
    elapsed = perf_counter_ns() - start
    assert actual == wanted
    image = work/"program"
    (work/"structured.s").write_bytes(actual)
    subprocess.run(["as","--64","structured.s","-o","structured.o"],cwd=work,check=True)
    obj = (work/"structured.o").read_bytes()
    assert obj == bundle.read(prefix+"structured.o")
    link = json.loads(bundle.read(prefix+"runtime-link.json"))
    for name in link["linkOrder"]:
        if name != "structured.o":
            (work/name).write_bytes(bundle.read(prefix+name))
    tool = ["cc",*link["ldFlags"]] if plan.get("executionModel") else ["ld",*link["ldFlags"],"-T",CODE/"allocation.ld"]
    subprocess.run([*tool,*link["linkOrder"],"-o",image],cwd=work,check=True)
    elf = image.read_bytes()
    assert elf == bundle.read(client+"/program")
    return {"functions":len(inputs),"builds":len(indexes),"insertions":sum(map(len,indexes.values())),
            "emissionNs":elapsed,"plan":digest(bundle.read(prefix+"semantic-plan.json")),
            "source":digest(bundle.read(prefix+"input-project.cj1")),"assembly":digest(actual),
            "object":digest(obj),"elf":digest(elf)}


def emission(work):
    records = {}
    for release, clients in (("r16-products",("elf","physical","regions","scheduler","virtual")),
                             ("r19-g01-products",("physical",)),("r19-modules",("old","updated")),
                             ("r19-q8-products",("q8",))):
        with ZipFile(EVIDENCE/(release+".zip")) as bundle:
            for client in clients:
                records[release+"/"+client] = emitter_case(bundle, client, work)
    return records


def duplicate_definition():
    from structured_semantic import Analysis
    with ZipFile(EVIDENCE/"r19-g01-products.zip") as z:
        source = json.loads(z.read("physical/program.build/resolved.cj1"))
    functions = next(m["functions"] for m in source["modules"] if m["functions"])
    functions.append(functions[0])
    try:
        Analysis(source,None)
    except Diagnostic as exc:
        assert exc.code == "DuplicateDefinition",exc.code
        return {"code":exc.code,"definition":exc.detail}
    raise AssertionError("admitted a duplicate definition")


def linked_image_guard():
    if hasattr(structured_build,"verify_linked_image"):
        return structured_build.verify_linked_image
    # Replay only the actual O1 guard from the checkout being measured. This
    # allows identical file faults without changing the in-process compiler.
    source = Path(structured_build.__file__)
    module = ast.parse(source.read_bytes())
    build = next(n for n in module.body if isinstance(n,ast.FunctionDef) and n.name == "build")
    guards = [n for n in build.body if isinstance(n,ast.If) and "program.read_bytes()" in ast.unparse(n.test)]
    assert len(guards) == 1
    code = compile(ast.Module(body=guards,type_ignores=[]),str(source),"exec")

    def original(program, expected):
        exec(code, vars(structured_build), {"program":program,"link":{"artifactHash":expected}})
    return original


class ObservedReader:
    def __init__(self, stream, operations, after_first):
        self.stream = stream
        self.operations = operations
        self.after_first = after_first

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.stream.close()

    def readable(self):
        return True

    def read(self, size=-1):
        data = self.stream.read(size)
        self.operations.append(("read",size,len(data)))
        if self.after_first is not None:
            action, self.after_first = self.after_first, None
            action()
        return data

    def readinto(self, buf):
        size = self.stream.readinto(buf)
        self.operations.append(("readinto",len(buf),size))
        return size


def observed_guard(path, pin, after_prefix=None):
    guard = linked_image_guard()
    opens = []
    original = Path.open

    def traced(file, *args, **kwargs):
        stream = original(file,*args,**kwargs)
        if file != path:
            return stream
        operations = []
        opens.append(operations)
        return ObservedReader(stream,operations,after_prefix if len(opens)==1 else None)

    with patch.object(Path,"open",traced):
        try:
            guard(path,pin)
        except Diagnostic as exc:
            status = exc.code
        else:
            status = "Accepted"
    return {"status":status,"opens":len(opens),"ops":opens,
            "logicalBytes":sum(row[2] for ops in opens for row in ops)}


def bundle_files(name, client, dest):
    dest.mkdir()
    with ZipFile(EVIDENCE/(name+".zip")) as z:
        image = dest/"image"
        image.write_bytes(z.read(client+"/program"))
        manifest = json.loads(z.read(client+"/program.manifest.json"))
        files = {}
        for part in manifest["intermediates"]:
            files[part] = dest/part
            files[part].write_bytes(z.read(client+"/program.build/"+part))
    return image,manifest,files


def image_cases(work):
    old,old_manifest,old_files = bundle_files("r19-g01-products","physical",work/"old")
    image,manifest,files = bundle_files("r19-q4-products","q4",work/"incoming")
    raw = image.read_bytes()
    pin = manifest["artifactHash"]
    changed = raw[:-1]+bytes([raw[-1]^1])
    wrong_pin = digest(b"unrelated")
    probes = {}
    for name,content,expected_pin,status in (
            ("valid",raw,pin,"Accepted"),("truncated-prefix",raw[:3],pin,"BackendIdentity"),
            ("truncated-body",raw[:64],pin,"BackendIdentity"),("corrupt",changed,pin,"BackendIdentity"),
            ("foreign-format",b"DATA"+raw[4:],pin,"BackendIdentity"),
            ("wrong-sha",raw,wrong_pin,"BackendIdentity")):
        image.write_bytes(content)
        row = observed_guard(image,expected_pin)
        assert row["status"] == status, (name,row)
        probes[name] = row
    # Keep allocation measurement independent of the read-observer wrappers.
    guard = linked_image_guard()
    for label,data in (("valid",raw),("foreign-format",b"DATA"+raw[4:])):
        image.write_bytes(data)
        tracemalloc.start()
        try:
            guard(image,pin)
        except Diagnostic:
            assert label == "foreign-format"
        else:
            assert label == "valid"
        finally:
            probes[label]["pythonPeakBytes"] = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()

    output = work/"accepted"
    publish(output,old,old_manifest,old_files)
    old_revision = output.resolve()

    def unchanged():
        assert output.resolve() == old_revision and file_hash(output) == old_manifest["artifactHash"]
        obs = json.loads((EVIDENCE/"r19-g01.json").read_bytes())["expected"]
        wire = lambda words: struct.pack("<"+"Q"*len(words),*words)
        proc = subprocess.run([output],input=wire(obs["inputWords"]),capture_output=True,timeout=10)
        assert (proc.returncode,proc.stdout,proc.stderr) == (obs["exit"],b"".join(map(wire,obs["replies"])),b"")

    def reject_publication():
        try:
            publish_verified(output,image,manifest,files,None,None,None)
        except Diagnostic as exc:
            assert exc.code == "ELFIdentity",exc.code
            return exc.code
        raise AssertionError("published a different ELF")

    def swap():
        replacement = image.with_name("replacement")
        replacement.write_bytes(changed)
        replacement.replace(image)

    image.write_bytes(raw)
    prefix_race = observed_guard(image,pin,swap)
    assert prefix_race["status"] in {"Accepted","BackendIdentity"}
    prefix_race["publication"] = reject_publication()
    unchanged()
    image.write_bytes(raw)
    assert observed_guard(image,pin)["status"] == "Accepted"
    swap()
    after_hash = reject_publication()
    unchanged()
    # Exercise the independent check on the actual staged copy. Replacement
    # happens after publish_verified matched the caller's image.
    image.write_bytes(raw)
    original_copy = shutil.copyfile
    replaced = []
    def replace_before_copy(src,dst,*args,**kwargs):
        if Path(src) == image:
            swap()
            replaced.append(True)
        return original_copy(src,dst,*args,**kwargs)
    with patch.object(shutil,"copyfile",replace_before_copy):
        during_copy = reject_publication()
    assert replaced == [True]
    unchanged()
    return {"imageBytes":len(raw),"elf":pin,"guards":probes,"replacementAfterPrefix":prefix_race,
            "replacementAfterHash":after_hash,"replacementDuringCopy":during_copy,"oldExecutable":file_hash(output)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-o2-backend-") as tmp:
        work = Path(tmp)
        result = {"emission":emission(work),"duplicate":duplicate_definition(),
                  "elfIO":image_cases(work),"test":file_hash(Path(__file__))}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print("Accepted CC01 assembly, object, ELF and CC02 pinned file/publication controls")
