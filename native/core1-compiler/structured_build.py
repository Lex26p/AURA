"""Resolve the structured Core1 modules and publish the checked native program."""
import json
import re
from pathlib import Path

from core1_profile import CORE1_DOCUMENT_BYTES, _non_integer, _target_integer, _unique
from flow_wire import FlowPolicy
from frontend import Diagnostic, array, name, qualified, require
from publication import canonical, digest, file_hash, publish
from structured_semantic import Analysis

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FEATURES = {"closed-sums","generics","data-flow","target-sizes","structured-places"}
R10_RECEIPT = "sha256:8c1b3c794a0858f3e78799693218a9b221fecc6e36634f8afe42802d0ed2c99e"


def resolve(model, directory, output=None):
    name(model["project"]["id"])
    qualified(model["project"]["entry"])
    require({c["id"] for c in model["project"]["requires"]} == FEATURES,
            "incompatible capability in structured-places project")
    modules = []
    receipts = {}
    size = len(canonical(model))
    require(bool(array(model["modules"])), "empty module list")
    for row in model["modules"]:
        if not isinstance(row,dict) or set(row)!={"source"}:
            modules.append(row)
            continue
        filename = row["source"]
        require(isinstance(filename,str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.cj1",filename)
                and filename not in receipts, "expected a unique sibling CJ1 module")
        path = (directory/filename).resolve()
        require(path.parent==directory.resolve(), "module outside project directory")
        if output is not None and path==output.resolve():
            raise Diagnostic("OutputConflict",str(output),"publish",None)
        try:
            with path.open("rb") as stream:
                raw=stream.read(CORE1_DOCUMENT_BYTES-size+1)
            size+=len(raw)
            require(size<=CORE1_DOCUMENT_BYTES, "module set exceeds Core1 document budget")
            module=json.loads(raw.decode("utf8"),object_pairs_hook=_unique,parse_float=_non_integer,
                              parse_constant=_non_integer,parse_int=_target_integer)
        except (OSError,ValueError,RecursionError) as exc:
            raise Diagnostic("InvalidCJ1",filename) from exc
        receipts[filename]=digest(raw)
        modules.append(module)
    return {**model,"modules":modules},receipts


def analyze(model,image):
    policy=FlowPolicy(image)
    return Analysis(model,policy).run()


def build(model, output, work, image, producer, origin):
    import structured_backend
    r10=ROOT/"evidence/core1/r10-build-manifest.json"
    if file_hash(r10)!=R10_RECEIPT or json.loads(r10.read_bytes())["nativeProducer"]!=producer["buildID"]:
        raise Diagnostic("CompilerIdentity","R10 accepted producer","bootstrap","frontend")
    plan=analyze(model,image)
    artifacts={}

    def record(filename,value):
        path=work/filename
        path.write_bytes(canonical(value))
        artifacts[filename]=path
        return path

    admitted=record("semantic-plan.json",plan)
    source=record("resolved.cj1",model)
    persisted=json.loads(admitted.read_bytes())
    if persisted!=plan:
        raise Diagnostic("SemanticIdentity","persisted plan differs from admission","backend","semantic")
    program,link,objects=structured_backend.compile_native(persisted,work)
    if program.read_bytes()[:4]!=b"\x7fELF" or file_hash(program)!=link["artifactHash"]:
        raise Diagnostic("BackendIdentity","structured ELF","elf","backend")
    artifacts.update(objects)
    record("runtime-link.json",link)
    project=model["project"]
    hosts=[HERE/f for f in ("cli.py","structured_build.py","structured_semantic.py","structured_backend.py",
                             "flow_wire.py","wire.py","frontend.py","allocation_link.py","publication.py")]
    hosts.extend((ROOT/"tools/core1_profile.py",ROOT/"manifests/core1-profile.json",
                  ROOT/"archive/core0-rc1/w5/elf.py"))
    manifest={"format":"AURA.Core1.ProgramBuild/1","project":project["id"],"entry":project["entry"],
              "languageProfile":"Core1","profileVersion":project["profileVersion"],"abi":project["abi"],
              "requires":project["requires"],"catalogs":project["catalogs"],"sourceHash":file_hash(source),
              "sourceFiles":origin,"catalogHashes":{k:file_hash(ROOT/"catalog"/(k+".json")) for k in project["catalogs"]},
              "hostSources":{p.name:file_hash(p) for p in hosts},"compiler":{k:producer[k] for k in
                  ("compilerVersion","buildID","artifactHash","implementationProfile")},
              "hostProfile":{"release":"R11/1","previous":"R10/1","acceptedReleaseManifest":R10_RECEIPT},
              "nativePolicy":"--flow","backend":"structured-places/1 linux-sysv-amd64",
              "intermediates":{k:file_hash(v) for k,v in artifacts.items()},"artifactHash":file_hash(program)}
    manifest["buildID"]=digest(b"aura:core1-program:build:1\0"+canonical(manifest))
    return publish(output,program,manifest,artifacts)
