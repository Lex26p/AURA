"""Resolve the structured Core1 modules and publish the checked native program."""
import hashlib
import json
import re
from pathlib import Path

from core1_profile import CORE1_DOCUMENT_BYTES, _non_integer, _target_integer, _unique
from flow_wire import FlowPolicy
from frontend import Diagnostic, array, name, qualified, require
from publication import canonical, digest, file_hash
from structured_semantic import Analysis

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FEATURES = {"closed-sums","generics","data-flow","target-sizes","structured-places"}
R10_RECEIPT = "sha256:8c1b3c794a0858f3e78799693218a9b221fecc6e36634f8afe42802d0ed2c99e"
R12_RECEIPT = "sha256:0cd8f20fecb38d674734fd248e03e28e96c5ae294250def4c1acde5088bab86a"
R14_RECEIPT = "sha256:c1b20ecc8de56cbf39c75208ea6e0261102a9362e56b27f4075df5e2b0ce1913"
R13_RECEIPT = "sha256:c651c771de73852bccfc9c6273d48df739ea2cfd5b6b7e06ca178fd4ea2e9495"


def resolve(model, directory, source_size, output=None, *, control=None):
    from data_profile import budget, pinned_source, selected
    extended=selected(model)
    name(model["project"]["id"])
    qualified(model["project"]["entry"])
    requested={c["id"] for c in model["project"]["requires"]}
    supported=FEATURES|{"data-model"} if extended else FEATURES
    if "memory-regions" in requested and extended:
        supported=supported|{"memory-regions"}
        if "system-machine" in requested:
            supported=supported|{"system-machine"}
            if "execution-model" in requested:
                supported=supported|{"execution-model"}
    if "library-modules" in requested:
        supported=supported|{"library-modules"}
    if extended and "scalar-fp" in requested:
        supported=supported|{"scalar-fp"}
    if "memory-regions" in supported and "nominal-generics" in requested:
        supported=supported|{"nominal-generics"}
    require(requested==supported,
            "incompatible capability in structured-places project")
    modules = []
    receipts = {}
    size = source_size if extended else len(canonical(model))
    project_limit=budget("AURA_MAX_PROJECT_BYTES") if extended else CORE1_DOCUMENT_BYTES
    if project_limit is not None and size>project_limit:
        raise Diagnostic("ProjectBudgetExceeded",size,"frontend",None)
    require(bool(array(model["modules"])), "empty module list")
    for row in model["modules"]:
        pin=None
        if extended and isinstance(row,dict) and "example" in row:
            path,filename,pin=pinned_source(row,ROOT)
        elif isinstance(row,dict) and set(row)=={"source"}:
            filename = row["source"]
            require(isinstance(filename,str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]*\.cj1",filename),
                    "expected a sibling CJ1 module")
            path = (directory/filename).resolve()
            require(path.parent==directory.resolve(), "module outside project directory")
        else:
            modules.append(row)
            continue
        require(filename not in receipts,"duplicate source module")
        if output is not None and path==output.resolve():
            raise Diagnostic("OutputConflict",str(output),"publish",None)
        try:
            with path.open("rb") as stream:
                raw=stream.read(CORE1_DOCUMENT_BYTES+1)
            size+=len(raw)
            require(len(raw)<=CORE1_DOCUMENT_BYTES,"module exceeds Core1 document budget")
            if project_limit is not None and size>project_limit:
                raise Diagnostic("ProjectBudgetExceeded" if extended else "InvalidCore1CJ1",
                                 "module set exceeds project budget","frontend",None)
            if pin is not None and digest(raw)!=pin:
                raise Diagnostic("SourcePinMismatch",filename,"frontend",None)
            if control is not None:
                control.capture(filename, len(modules), raw)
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


def verify_linked_image(program, expected_hash):
    with program.open("rb", buffering=0) as stream:
        magic = stream.read(4)
        if magic == b"\x7fELF":
            # Continue from this descriptor and include the bytes already read.
            checksum = hashlib.sha256(magic)
            hashlib.file_digest(stream, lambda: checksum)
            if "sha256:" + checksum.hexdigest() == expected_hash:
                return
    raise Diagnostic("BackendIdentity", "structured ELF", "elf", "backend")


def build(model, output, work, image, producer, origin, provider_path=None, *, source_path=None,compiler_path=None,delivery=None,control=None):
    import sys
    import data_profile
    import structured_backend
    from consistency_inputs import capture, initial_environment, used_environment, match, RELEASE
    from consistency_gate import chain, publish_verified
    from consistency_link import reproduce
    from consistency_semantic import sir as semantic_contract
    env=initial_environment(model,image,provider_path)
    captured = {control.module_name: control.raw} if control is not None and control.raw is not None else {}
    artifacts=capture(source_path,model,origin,work,captured=captured)
    if delivery is not None:
        from system_modules import persist
        artifacts.update(persist(delivery,work))
    r10=ROOT/"evidence/core1/r10-build-manifest.json"
    if file_hash(r10)!=R10_RECEIPT or json.loads(r10.read_bytes())["nativeProducer"]!=producer["buildID"]:
        raise Diagnostic("CompilerIdentity","R10 accepted producer","bootstrap","frontend")
    plan=control.analyze(model,image) if control is not None else analyze(model,image)
    if delivery is not None:
        from system_modules import verify_contracts
        verify_contracts(plan,delivery["identity"])

    def record(filename,value):
        path=work/filename
        path.write_bytes(canonical(value))
        artifacts[filename]=path
        return path

    admitted=record("semantic-plan.json",plan)
    if control is not None:
        record(control.receipt_file, control.receipt)
        if control.manifest_key == "sh3Index":
            record("sh3-definitions.json",control.receipt["result"])
    source=record("resolved.cj1",model)
    sir=semantic_contract(plan)
    typed=record("sir.json",sir)
    early={k:file_hash(p) for k,p in artifacts.items()}
    persisted=json.loads(admitted.read_bytes())
    if persisted!=plan:
        raise Diagnostic("SemanticIdentity","persisted plan differs from admission","backend","semantic")
    try:
        program,link,objects=structured_backend.compile_native(persisted,work,provider_path,sir=json.loads(typed.read_bytes()))
    except (RuntimeError,ValueError) as exc:
        raise Diagnostic("BackendContract",str(exc),"backend","semantic") from exc
    for k,pin in early.items():
        match(artifacts[k],pin,"SemanticIdentity" if k=="semantic-plan.json" else "SIRIdentity" if k=="sir.json" else "SourceIdentity")
    verify_linked_image(program, link["artifactHash"])
    artifacts.update(objects)
    record("runtime-link.json",link)
    rebuilt=reproduce(plan,work,link,program)
    used=used_environment(env,model,image,link,provider_path)
    project=model["project"]
    hosts=[HERE/f for f in ("cli.py","structured_build.py","structured_semantic.py","structured_backend.py",
                             "flow_wire.py","wire.py","frontend.py","allocation_link.py","publication.py")]
    hosts.extend((ROOT/"tools/core1_profile.py",ROOT/"manifests/core1-profile.json",
                  ROOT/"archive/core0-rc1/w5/elf.py"))
    profile={"release":"R11/1","previous":"R10/1","acceptedReleaseManifest":R10_RECEIPT}
    backend="structured-places/1 linux-sysv-amd64"
    if data_profile.selected(model):
        r11=ROOT/"evidence/core1/r11-build-manifest.json"
        if file_hash(r11)!=data_profile.R11_RECEIPT or json.loads(r11.read_bytes())["producer"]["buildID"]!=producer["buildID"]:
            raise Diagnostic("CompilerIdentity","R11 accepted producer","bootstrap","frontend")
        hosts.extend(Path(module.__file__).resolve() for module in sys.modules.copy().values()
                     if getattr(module,"__file__",None) and Path(module.__file__).resolve().parent==HERE)
        profile={"release":"R12/1","previous":"R11/1","acceptedReleaseManifest":data_profile.R11_RECEIPT,
                 "specializationBudget":data_profile.specialization_budget(),"projectBytesBudget":data_profile.budget("AURA_MAX_PROJECT_BYTES")}
        backend="data-model/1 linux-sysv-amd64"
    if plan.get("regionModel"):
        previous=ROOT/"evidence/core1/r12-build-manifest.json"
        if file_hash(previous)!=R12_RECEIPT or json.loads(previous.read_bytes())["producer"]!=manifest_producer(producer):
            raise Diagnostic("CompilerIdentity","R12 accepted producer","bootstrap","frontend")
        profile.update(release="R13/1",previous="R12/1",acceptedReleaseManifest=R12_RECEIPT)
        backend="memory-regions/1 linux-sysv-amd64"
    if plan.get("machineModel"):
        previous=ROOT/"evidence/core1/r13-build-manifest.json"
        if file_hash(previous)!=R13_RECEIPT or json.loads(previous.read_bytes())["producer"]!=manifest_producer(producer):
            raise Diagnostic("CompilerIdentity","R13 accepted producer","bootstrap","frontend")
        profile.update(release="R14/1",previous="R13/1",acceptedReleaseManifest=R13_RECEIPT)
        backend="system-machine/1 linux-sysv-amd64"
    if plan.get("executionModel"):
        previous=ROOT/"evidence/core1/r14-build-manifest.json"
        if file_hash(previous)!=R14_RECEIPT:
            raise Diagnostic("CompilerIdentity","R14 accepted release","bootstrap","frontend")
        profile.update(release="R15/1",previous="R14/1",acceptedReleaseManifest=R14_RECEIPT)
        backend="execution-model/1 linux-sysv-amd64 pthread"
    manifest={"format":"AURA.Core1.ProgramBuild/1","project":project["id"],"entry":project["entry"],
              "languageProfile":"Core1","profileVersion":project["profileVersion"],"abi":project["abi"],
              "target":"linux-x86_64-sysv",
              "requires":project["requires"],"catalogs":project["catalogs"],"sourceHash":file_hash(source),
              "sourceFiles":origin,"catalogHashes":{k:file_hash(ROOT/"catalog"/(k+".json")) for k in project["catalogs"]},
              "hostSources":{p.name:file_hash(p) for p in hosts},"compiler":manifest_producer(producer),
              "hostProfile":profile,
              "nativePolicy":"--flow","backend":backend,
              "intermediates":{k:file_hash(v) for k,v in artifacts.items()},"artifactHash":link["artifactHash"]}
    if control is not None:
        manifest[control.manifest_key] = control.receipt["authority"]["admissionID"]
    graph=chain(manifest["intermediates"],manifest,used,rebuilt)
    attestation=record("provenance.json",graph)
    pin=file_hash(attestation)
    manifest["intermediates"]["provenance.json"]=pin
    manifest["consistency"]={"release":"R16/1","provenance":pin,"previous":RELEASE,"root":graph["stages"]["link"]["id"]}
    manifest["buildID"]=digest(b"aura:core1-program:build:1\0"+canonical(manifest))
    return publish_verified(output,program,manifest,artifacts,source_path,compiler_path,provider_path)


def manifest_producer(producer):
    return {name:producer[name] for name in ("compilerVersion","buildID","artifactHash","implementationProfile")}
