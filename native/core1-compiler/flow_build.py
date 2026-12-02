"""Admit, lower and publish a Core1 data-flow project through the archived W5 route."""
import json
from pathlib import Path

import bootstrap
from core1_profile import generics_budget
from frontend import Diagnostic
from publication import canonical, digest, file_hash, publish

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def record(directory, name, value):
    path = directory / name
    path.write_bytes(canonical(value))
    return path


def encoding_gate(model, plan, carrier, encode):
    """Check the actual bytes handed to Stage 2 against the admitted semantic plan."""
    reproduced = encode(model, plan)
    if carrier.read_bytes() != reproduced:
        raise Diagnostic("CarrierPlanMismatch", {"stageInput": file_hash(carrier),
                         "expected": digest(reproduced)}, "carrier", "sir")


def host_sources(semantic, backend, linker, ownership, packages, resources):
    filenames = {"cli.py", "frontend.py", "publication.py", "flow_build.py", "bootstrap.py",
                 "flow_wire.py", "wire.py", "carrier.py", "frame_layout.py",
                 *semantic.HOST_SOURCES, *backend.HOST_SOURCES, *linker.HOST_SOURCES}
    if packages:
        filenames.add("module_package.py")
    if ownership:
        filenames.add("owned_backend.py")
    if resources:
        filenames.add("resource_backend.py")
    paths = [HERE / filename for filename in sorted(filenames)]
    paths.extend([ROOT/"tools/core1_profile.py", ROOT/"manifests/core1-profile.json"])
    return {path.name:file_hash(path) for path in paths}


def build(model, output, work, image, producer, checked_backend, library_receipt=None):
    import flow_backend
    import flow_link
    import flow_semantic

    owners = library_receipt["moduleOwners"] if library_receipt else None
    project = model["project"]
    plan = flow_semantic.analyze(model, image, budget=generics_budget(), owners=owners)
    if library_receipt is not None:
        from module_package import verify_resolution
        verify_resolution(plan,library_receipt)
    plan_bytes = canonical(plan)
    plan_path = work/"semantic-plan.json"
    plan_path.write_bytes(plan_bytes)
    source = record(work, "resolved.cj1", model)
    sir_model = {**plan, "profile":project, "semanticPlanID":digest(plan_bytes)}
    sir = record(work, "core1.sir", sir_model)
    carrier = work/"carrier.cj1"
    carrier.write_bytes(flow_backend.encode(model, plan))
    admitted = json.loads(plan_path.read_bytes())
    if canonical(admitted) != plan_bytes or json.loads(sir.read_bytes()) != sir_model:
        raise Diagnostic("SemanticIdentity", "logical plan changed during lowering", "carrier", "sir")
    encoding_gate(model, admitted, carrier, flow_backend.encode)
    physical, ir, w5, expected, verdict, artifacts = checked_backend(work, producer, sir, carrier)
    if file_hash(physical) != w5["artifactHash"]:
        raise Diagnostic("BackendIdentity", "physical carrier image", "elf", "backend")
    program, link = flow_link.link(work, ir, w5, model, admitted)
    if file_hash(program) != link["artifactHash"]:
        raise Diagnostic("RuntimeLinkIdentity", "flow ELF", "elf", "backend")
    artifacts.update({"semantic-plan.json":plan_path, "resolved.cj1":source,
                      "runtime-link.json":record(work,"flow-link.json",link)})
    if library_receipt:
        artifacts["dependencies.json"] = record(work,"dependencies.json",library_receipt)
    catalog = {key:file_hash(ROOT/"catalog"/(key+".json")) for key in project["catalogs"]}
    ownership = {"id":"generic-ownership","version":1} in project["requires"]
    resources = {"id":"resource-results","version":1} in project["requires"]
    if resources:
        for obj in link["applicationObjects"]:
            artifacts[obj]=ir/obj
        artifacts["flow-runtime.o"]=work/"flow-runtime.o"
        artifacts["owned_storage-runtime.o"]=work/"owned_storage-runtime.o"
    host = host_sources(flow_semantic,flow_backend,flow_link,ownership,library_receipt,resources)
    environment = {"producer":producer["buildID"],"abi":project["abi"], "catalogs":catalog,
                   "host":host,"plan":digest(plan_bytes),"dependencies":digest(canonical(library_receipt))}
    flow = {"phase":"data-flow/1","nativePolicy":"--flow","plan":digest(plan_bytes),
            "carrier":file_hash(carrier),"profile":digest(canonical(project)),
            "specializationKey":digest(b"aura:core1:flow-specialization:1\0"+canonical(environment)),
            "physicalBuild":w5["buildID"],"carrierImage":w5["artifactHash"],
            "objects":w5["objects"],"runtimeLink":file_hash(artifacts["runtime-link.json"])}
    manifest = {"format":"AURA.Core1.ProgramBuild/1","project":project["id"],"entry":plan["entry"],
                "languageProfile":"Core1","profileVersion":project["profileVersion"],"abi":project["abi"],
                "requires":project["requires"],"catalogs":project["catalogs"],"catalogHashes":catalog,
                "hostSources":host,"sourceHash":library_receipt["clientSourceHash"] if library_receipt else file_hash(source),
                "resolvedSourceHash":file_hash(source),"compiler":{k:producer[k] for k in
                ("buildID","artifactHash","compilerVersion","implementationProfile")},
                "bootstrap":expected,"producer":producer["producer"],"dataFlow":flow,
                "backend":{"buildID":w5["buildID"],"validationID":w5["validationID"],
                           "adapterAudit":verdict["adapterAudit"],"stages":verdict["stages"]},
                "intermediates":{name:file_hash(p) for name,p in artifacts.items()},
                "artifactHash":file_hash(program)}
    if library_receipt:
        manifest["libraryModules"] = library_receipt
    manifest["hostProfile"] = {"release":"R10/1","profileHash":host["core1-profile.json"],
                               "nativeProducer":producer["buildID"],"sealedRelease":bootstrap.R9_PACKAGE_SHA}
    manifest["buildID"] = digest(b"aura:core1-program:build:1\0"+canonical(manifest))
    return publish(output,program,manifest,artifacts)
