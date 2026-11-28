"""Build a separately identified W8.7 probe with one guarded, canonical jLink block."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.backend.api import Backend
from native.semantic.build import make_module, one, partition
from native.stage1.project import pin
from native.semantic.link_check import check_stack
from native.stage1.backend_revision import derive
from native.stage1.identity import compiler_release
from native.frontend.config import binding
from w1.wire import cj1
from w2.artifact import SemanticResult
from w2.semantic import compile_result
from w4.isa import function_symbol
from w5.inputs import open_project
from w5 import driver
from w5.support import sha, wire


def qualified_objects(out,objects,original,definitions):
    paths, units = [],[]
    for row in original["units"]:
        filename = objects/row["cache"]/"impl.o"
        if "jLink" in row["exports"]:
            projected,imports = make_module([definitions[n] for n in row["exports"]],definitions,"nativeBackend")
            assert imports==row["imports"]
            key = sha(projected+original["compiler"].encode())[7:]
            row = one((projected,key,out/"objects",row["exports"],imports,"nativeBackend"))
            if "failure" in row: raise ValueError(row["failure"])
            filename=out/"objects"/key/"impl.o"
        elif not filename.is_file():
            projected,imports=make_module([definitions[n] for n in row["exports"]],definitions,"nativeBackend")
            if sha(projected)!=row["source"] or imports!=row["imports"]:
                raise ValueError("cannot reproduce the registered original W8.7 projection")
            built=one((projected,row["cache"],out/"objects",row["exports"],imports,"nativeBackend"))
            if built.get("object")!=row["object"]:
                raise ValueError("cannot reproduce the registered original W8.7 object")
            filename=out/"objects"/row["cache"]/"impl.o"
        if sha(filename.read_bytes())!=row["object"]:
            raise ValueError("W8.7 object content differs from selected receipt")
        units.append(row)
        paths.append(filename)
    return paths,units,{"recompiledChangedUnits":1}


def release_objects(directory,source_hash,revision):
    identity=compiler_release(directory/"aura-stage1")
    manifest=json.loads((directory/"aura-stage1.manifest.json").read_bytes())
    component=manifest["components"]["backend"]
    if (component["sourceHash"],component["sourceRevision"])!=(source_hash,revision):
        raise ValueError("release is missing the guarded canonical backend revision")
    units=[row for row in manifest["compilerUnits"] if row["component"]=="backend"]
    paths=[directory/"objects"/f"{row['unit']:03d}"/"impl.o" for row in units]
    for row,path in zip(units,paths,strict=True):
        if sha(path.read_bytes())!=row["object"] or manifest["objectHashes"][f"unit{row['unit']:03d}"]!=row["object"]:
            raise ValueError("retained object differs from linked Stage 1 manifest")
    identifier=sha(wire([source_hash,component["providerRevision"],[r["object"] for r in units]]))
    if manifest["componentHashes"]["backend"]!=identifier:
        raise ValueError("Stage 1 backend component identity")
    return paths,units,{"recompiledChangedUnits":0,"stage1":identity,"backendComponent":identifier}


def image(out,objects,stage1=None):
    source = ROOT/"native/backend"
    original = (ROOT/"evidence/bootstrap/w8.7/component.json").read_bytes()
    registry = json.loads((ROOT/"manifests/native-backend.json").read_bytes())
    assert sha(original)==registry["componentManifestSHA256"]
    original = json.loads(original)
    raw = (source/"backend.cj1").read_bytes()
    assert sha(raw)==original["source"]
    project=json.loads(raw)
    content,derived=derive(raw,project)
    mod, = derived["modules"]
    definitions = {row["id"]:row for row in mod["definitions"] if row["id"]!="run"}
    out.mkdir(parents=True,exist_ok=True)
    (out/"backend.cj1").write_bytes(content)
    (out/"literals.json").write_bytes((source/"literals.json").read_bytes())
    if stage1:
        paths,units,provenance=release_objects(stage1,sha(content),derived["revisionID"])
    else:
        paths,units,provenance=qualified_objects(out,objects,original,definitions)
    target = out/"backend.so"
    symbols = original["symbols"]
    imported = sorted(set().union(*(row["imports"] for row in units)))
    aliases = ["--defsym="+function_symbol(["nativeBackend","links",n])+"="+symbols[n] for n in imported]
    subprocess.run(["ld","-shared","-Bsymbolic","-z","defs","-z","noexecstack","--build-id=none",
                    "-o",target,*aliases,*paths],check=True)
    deps = {name:{op["args"][0]["local"] for block in row["body"]["blocks"]
                  for op in block["operations"] if op["op"]=="call"} for name,row in definitions.items()}
    seal = {**original,"image":sha(target.read_bytes()),"source":sha(content),
            "units":units,"stack":check_stack(target,symbols,deps)}
    (out/"component.json").write_bytes(wire(seal))
    return {"source":seal["source"],"image":seal["image"],"revision":derived["revisionID"],
            "parent":project["revisionID"],"totalObjects":len(units),**provenance}


def diagnostic_input(artifacts):
    """Recreate the real W5 unit independently when the original diagnostic files are absent."""
    a,b=artifacts/"sir.json",artifacts/"oir.json"
    if not a.exists() or not b.exists():
        artifacts.mkdir(parents=True,exist_ok=True)
        _,frontend=pin(ROOT/"native/frontend/frontend.cj1")
        rows=frontend["modules"][0]["definitions"]
        functions={r["id"]:r for r in rows}
        _,third=list(partition({"frontend":rows}))[3]
        raw,_=make_module(third,functions,frontend["project"]["id"])
        if sha(raw)!="sha256:c524d76fd0ebcfd50f9faf1067435f3598dede09949e655b5cde036188b6c605":
            raise ValueError("W8.9 regression unit changed")
        with TemporaryDirectory(prefix="aura-sentinel-input-") as name, Backend() as producer:
            work=Path(name)
            path=work/"unit.cj1"
            path.write_bytes(raw)
            sir=compile_result(open_project(path,work),budget=1_000_000)
            a.write_bytes(sir.export_result())
            producer.reset()
            candidate=producer.call("boBuild",producer.arena.store(sir.model()))
            b.write_bytes(producer.export(candidate,sir.revision)[1])
    sraw,candidate=a.read_bytes(),b.read_bytes()
    s=json.loads(sraw)
    if (s["sirHash"],json.loads(candidate)["oirHash"])!=(
            "sha256:2d7f66df9aea387274398c9e96375ea17295676a7ed9800ae56e0c6266c01563",
            "sha256:96cacdf3da46466738462c1e6470b617203273408177ca88d93303ed792a1f0d"):
        raise ValueError("retained diagnostics differ from the observed compiler unit")
    return SemanticResult(s["revision"],s["root"],s["sirHash"],sraw),candidate


def study(out, artifacts):
    with TemporaryDirectory(prefix="aura-sentinel-") as folder:
        front = open_project(ROOT/"w5/examples/F-modules.cj1",Path(folder))
        sample = compile_result(front)
    hits = []
    for directory in (None,out):
        with Backend(implementation_dir=directory) as backend:
            oir = backend.oir(sample)
            mir = backend.mir(oir)
            hits.append([oir.oir_hash,mir.mir_hash,sha(backend.assembly(mir).encode())])
    assert hits[0]==hits[1]
    sir,candidate=diagnostic_input(artifacts)
    with Backend(implementation_dir=out) as backend:
        start=perf_counter()
        validation=backend.validate("oir",sir,candidate)
        elapsed=perf_counter()-start
        assert validation["diagnostic"]["code"]=="ResourceLimit", validation
        assert backend.arena.mem[64:68]==[0,0,0,0]
    return {"modularSample":{"oir":hits[0][0],"mir":hits[0][1],"assembly":hits[0][2]},
            "unit003":{"sirBytes":len(sir.export_result()),"sir":sir.sir_hash,"oirBytes":len(candidate),
                       "oir":json.loads(candidate)["oirHash"],"verdict":validation,"seconds":round(elapsed,3),
                       "nullSlot":[0,0,0,0]}}


def hosted(out):
    baseline=json.loads((ROOT/"evidence/bootstrap/w8.7/F-modules-execution.json").read_bytes())
    with TemporaryDirectory(prefix="aura-sentinel-hosted-") as name, Backend(implementation_dir=out) as b:
        exe=Path(name)/"program"
        with binding(driver,"build_oir",b.oir), binding(driver,"build_mir",b.mir), binding(driver,"assembly",b.assembly):
            m=driver.build(ROOT/"w5/examples/F-modules.cj1",exe)
        p=subprocess.run([exe],capture_output=True,timeout=15)
        assert m["artifactHash"]==sha(exe.read_bytes())==baseline["artifactHash"]
        assert (p.returncode,p.stdout.hex(),p.stderr.hex())==(
            baseline["observed"]["exitCode"],baseline["observed"]["stdoutHex"],baseline["observed"]["stderrHex"])
        return {"elf":m["artifactHash"],"exit":p.returncode,"stdout":p.stdout.hex(),"stderr":p.stderr.hex()}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--objects",type=Path,default=ROOT/"build/w8.7/final/objects")
    parser.add_argument("--stage1-build",type=Path,help="test exact object bytes selected by a guarded Stage 1 release")
    parser.add_argument("--artifacts",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--hosted-only",action="store_true")
    a=parser.parse_args()
    if a.hosted_only:
        record=json.loads(a.report.read_bytes())
    else:
        record={"tool":image(a.out.resolve(),a.objects.resolve(),a.stage1_build),"tests":study(a.out.resolve(),a.artifacts.resolve())}
    record["tests"]["hosted"]=hosted(a.out.resolve())
    a.report.write_bytes(wire(record)+b"\n")
    print(record["tests"],flush=True)
