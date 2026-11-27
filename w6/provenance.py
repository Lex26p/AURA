"""Independent byte provenance for the frozen bootstrap profile."""
import os
from pathlib import Path
import platform
import re
import shutil
import sys
from importlib import metadata
from importlib.util import find_spec
from functools import lru_cache

from .common import BASE, ROOT, Issue, Snapshot, need, parse, sha, stamp, wire

W5 = "588ecc9131a92856035fd892a8eb22172b215102d3d93932a791ebdcbbc16f2f"
W4 = "75b329ac082421c916b3582cdde61ed9cf15a48c98d776f93a35569da7925ae4"
W0 = "038c22fcf16d3d2b4e3bb29b6d963d071a28775019beb2e344370fec4aaf3686"
NAME = re.compile(r"(?:module\.(?:sir|oir|mir|s|o)|(?:unit[0-9]{4,}|start)\.[so]|sources\.json|core0\.ld|link\.map|(?:readelf|disassembly)\.txt|elf-validation\.json)\Z")
FINAL = {"buildID","artifactHash","objects","units","link","symbols","w4ObjectTextHash","intermediates","validation"}
PROFILE = ("format","compiler","frontend","targetProfile","abi","isa","backend","schemaVersions","machineOpCatalog",
           "runtime","linkerScriptHash","upstream","implementation","tools","assemblerFlags","linkerFlags")
HASH_CACHE = {}


def file_hash(path):
    path = Path(path)
    if path.is_symlink():
        path=path.resolve(strict=True)
    ident = stamp(path.stat())
    cached = HASH_CACHE.get(path)
    if cached is None or cached[0] != ident:
        snap = Snapshot()
        digest = sha(snap.read(path))
        snap.confirm()
        HASH_CACHE[path] = ident, digest
    return HASH_CACHE[path][1]


def trust():
    delivery = ROOT / "w5/manifest.json"
    need(file_hash(delivery)[7:] == W5, "BaselineMismatch", "W5")
    w5 = parse(delivery.read_bytes())["filesSHA256"]
    path = ROOT / "w4/manifest.json"
    need(file_hash(path)[7:] == W4, "BaselineMismatch", "W4")
    prev = parse(path.read_bytes())
    expected = {**prev["sourceBaselinesSHA256"], **prev["filesSHA256"]}
    need(file_hash(ROOT/"manifests/baseline.json")[7:] == W0, "BaselineMismatch", "W0")
    expected.update({p:h[7:] for p,h in parse((ROOT/"manifests/baseline.json").read_bytes())["files"].items()})
    for stage, count in (("w1",9),("w2",15),("w3",19)):
        path = stage.upper()+"_ACCEPTANCE.md"
        need(file_hash(ROOT/path)[7:] == expected[path], "BaselineMismatch", path)
        pattern = (r"\| (\w+\.py) \| ([a-f0-9]{64}) \|" if stage=="w1" else
                   r"\| \x60("+stage+r"/[^\x60]+)\x60 \| \x60([a-f0-9]{64})\x60 \|")
        rows = re.findall(pattern, (ROOT/path).read_text())
        need(len(rows) == count, "BaselineMismatch", stage)
        for name, digest in rows:
            expected[stage+"/"+name if stage=="w1" else name] = digest
    for name, digest in {**expected, **w5}.items():
        need(file_hash(ROOT/name)[7:] == digest, "BaselineMismatch", name)
    return {"w5Files":len(w5), "upstreamFiles":len(expected), "w5Seal":W5,
            "sourceClosure":sha(wire(expected))}


def versions():
    participants=("canonical.py","common.py","cli.py","entry.py","decoder.py","image.py","machine.py",
                  "physical_numeric.py","ir.py","oracle.py","evidence.py","harness.py","pipeline.py","provenance.py",
                  "tests/machine_faults.py","tests/ir_faults.py","gen_recipes.py","number_inputs.py","numeric.py")
    code={name:file_hash(BASE/name) for name in participants}
    objdump = shutil.which("objdump", path=os.defpath)
    if not objdump:
        raise Issue("MissingTool", "objdump", "Unknown")
    build_tools = {}
    for command in ("as","ld","objdump","readelf","objcopy","nm","llvm-objdump-21"):
        executable=shutil.which(command,path=os.defpath)
        build_tools[command]=file_hash(executable) if executable else None
    return {"criteriaVersion":"AURA.W6.Criteria/1", "criteriaHash":file_hash(BASE/"criteria.json"),
            "validatorVersion":sha(wire(code)), "oracleVersion":code.get("oracle.py"),
            "implementation":code, "python":file_hash(sys.executable), "gnuObjdump":file_hash(objdump),
            "installedBuildTools":build_tools, "schemaLibraries":schema_libraries(),
            "kernel":platform.release(),"machine":platform.machine(),"target":"linux-x64/1"}


@lru_cache(maxsize=1)
def library_paths():
    result=[]
    for name,modules in (("jsonschema",["jsonschema"]),("jsonschema-specifications",["jsonschema_specifications"]),
                         ("referencing",["referencing"]),("rpds-py",["rpds"]),("attrs",["attr","attrs"])):
        dist=metadata.distribution(name)
        paths=[]
        for mod in modules:
            spec=find_spec(mod)
            if spec is None:
                raise Issue("MissingTool",mod,"Unknown")
            for directory in spec.submodule_search_locations or ():
                folder=Path(directory)
                for p in sorted(folder.rglob("*")):
                    if p.is_file() and "__pycache__" not in p.parts:
                        paths.append((mod+"/"+str(p.relative_to(folder)),p))
        if not paths:
            raise Issue("DependencyIdentity",name,"Unknown")
        result.append((name,dist.version,paths))
    return result


def schema_libraries():
    return {name:{"version":version,"code":sha(wire({n:file_hash(p) for n,p in paths}))}
            for name,version,paths in library_paths()}


def check_claims(m, files, image):
    # Supplement the W6 ELF reader with the public W5 evidence reader for
    # producer-specific serialized summaries. Acceptance still requires W6's independent machine stages.
    from w5 import elf
    from .image import read
    expected={"frontend","sir","oir","mir","assembly","etRel","linkedELF","provenance"}
    need(m["validation"]==dict.fromkeys(expected,"Accepted"),"ProducerStageClaims","validation")
    whole=read(files["module.o"],1)[0]
    need(sha(whole[".text"]["data"])[7:]==m["w4ObjectTextHash"],"ObjectTextClaim","module.o")
    info=elf.inspect_image(image)
    need(info["symbols"]==m["symbols"],"SymbolClaim","symbols")
    proof=elf.verify_link(image,{n:files[n] for n in m["objectOrder"]},m["entrySymbol"])
    need(proof==m["link"],"LinkClaim","linked sections, symbols and relocations")
    trace=parse(files["elf-validation.json"])
    partition=elf.verify_partition(files["module.o"],{n:files[n] for n in m["objectOrder"] if n!="start.o"})
    expected_w4={"status":"Accepted","textHash":m["w4ObjectTextHash"],"textBytes":len(whole[".text"]["data"]),
                 "objectHash":sha(files["module.o"])[7:],"assemblyHash":sha(files["module.s"])[7:],
                 "mirHash":m["mirHash"],"tools":["GNU as","GNU objdump",m["tools"]["llvm-objdump"]["command"]]}
    need(trace["image"]==info and trace["linked"]==proof and trace["partition"]==partition
         and all(trace["w4"].get(k)==v for k,v in expected_w4.items()),
         "ProofClaim","elf-validation.json")


def bind_manifest(manifest,snapshot,baseline):
    sample = ROOT/"w5/artifacts/programs/A-hello/A-hello.manifest.json"
    sample_raw=snapshot.read(sample)
    accepted_raw=snapshot.read(ROOT/"w5/manifest.json")
    need(sha(accepted_raw)[7:]==W5,"BaselineMismatch","W5 anchor")
    accepted=parse(accepted_raw)
    need(sha(sample_raw)[7:]==accepted["filesSHA256"][sample.relative_to(ROOT).as_posix()],"BaselineMismatch","profile anchor")
    anchor = parse(sample_raw)
    for key in PROFILE:
        need(manifest[key] == anchor[key], "ProfileMismatch", key)
    need(manifest["upstream"]["sourceClosure"] == baseline["sourceClosure"], "BaselineMismatch", "sourceClosure")
    inputs = {k:v for k,v in manifest.items() if k not in FINAL}
    inputs["format"] = "AURA.BuildInputs/1"
    need(manifest["buildID"] == sha(b"aura:build:1\0"+wire(inputs)), "BuildIdentity", "inputs")


def profile(manifest, files, image, snapshot, baseline):
    need(manifest["artifactHash"] == sha(image), "ArtifactIdentity", "ELF")
    for name, digest in manifest["intermediates"].items():
        need(sha(files[name]) == digest, "IntermediateIdentity", name)
    for name, digest in manifest["objects"].items():
        need(name in files and sha(files[name]) == digest, "ObjectIdentity", name)
    need(manifest["assemblyHash"] == sha(files["module.s"]), "AssemblyIdentity", "module.s")
    need(manifest["sourceHash"] == sha(files["sources.json"]), "SourceIdentity", "sources.json")
    need(manifest["linkerScriptHash"] == sha(files["core0.ld"]), "LinkerIdentity", "core0.ld")
    mir=parse(files["module.mir"])
    project=next(p["project"] for p in parse(files["sources.json"]) if p["revisionID"]==manifest["revision"])
    entry=[project["id"],project["entry"]["module"],project["entry"]["def"]]
    fn=next((f for f in mir["functions"] if f["id"]==entry), None)
    need(fn is not None and fn["symbol"]==manifest["entrySymbol"] and fn["signature"]["parameters"]==[]
         and fn["signature"]["result"]=="U8","HostedEntry",entry)
    return {"buildID":manifest["buildID"], "files":len(files), "profile":manifest["targetProfile"],
            "w5ToolsAtBuild":manifest["tools"], "compilerIdentity":manifest["implementation"], **baseline}

