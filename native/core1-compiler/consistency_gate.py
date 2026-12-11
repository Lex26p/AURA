"""R16 receipt graph and publication/verification boundary for structured builds."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from consistency_inputs import BASELINE, RELEASE, ensure, match, verify_environment, verify_sources
from frontend import Diagnostic
from publication import canonical, digest, file_hash


FORMAT = "AURA.Core1.StructuredProvenance/1"
DOMAIN = b"aura:core1-program:build:1\0"
STAGE = {"semantic-plan.json":"SemanticIdentity", "sir.json":"SIRIdentity",
         "sh3-index.json":"SH3ReceiptIdentity","sh3-definitions.json":"SH3IndexIdentity",
         "lowering-map.json":"LoweringIdentity", "native-control.json":"ControlIdentity",
         "native-machine.json":"MachineIdentity", "resolved.cj1":"SourceIdentity",
         "runtime-link.json":"LinkIdentity", "provenance.json":"ProvenanceIdentity"}


def json_file(path, code):
    try:
        return json.loads(path.read_bytes())
    except (OSError,ValueError) as exc:
        raise Diagnostic(code, str(path),"consistency","semantic") from exc


def chain(pins, manifest, environment, reproduced):
    """Ordered DAG. Each edge names its producer, contracts and material parents."""
    proj=manifest["project"]
    catalog=manifest["catalogHashes"]
    records={}
    def add(name, form, producer, parents, outputs, inputs=None):
        rec={"format":form,"producer":producer,"parents":{n:records[n]["id"] for n in parents},
             "outputs":outputs,"inputs":inputs or {}}
        rec["id"]=digest(b"aura:r16:stage:1\0"+canonical({"stage":name,**rec}))
        records[name]=rec
    identity=digest(canonical(environment["repo"]))
    host={"implementation":identity,"python":environment["tools"]["python"]}
    add("reader","AURA.Core1.CJ1/1",host,[],{k:v for k,v in pins.items() if k.startswith("input-")},
        {"capabilities":manifest["requires"],"catalogs":catalog,"target":manifest["target"]})
    resolution={k:pins[k] for k in ("resolved.cj1","module-identity.json") if k in pins}
    if "sh2Control" in manifest:
        resolution["sh2-module.json"] = pins["sh2-module.json"]
    if "sh3Index" in manifest:
        for name in ("sh3-index.json","sh3-definitions.json"):
            resolution[name] = pins[name]
    add("resolve","AURA.Core1.CJ1/1",host,["reader"],resolution)
    add("semantic","AURA.Core1.StructuredPlan/2",{**host,"nativeFlow":manifest["compiler"]},
        ["resolve"],{"semantic-plan.json":pins["semantic-plan.json"]},
        {"hostProfile":manifest["hostProfile"],"route":manifest["backend"]})
    add("sir","AURA.Core1.SIR/2",host,["semantic"],{"sir.json":pins["sir.json"]})
    prev="sir"
    if "scalar-oir.json" in pins:
        for stage in ("oir","mir"):
            name="scalar-"+stage+".json"
            add(stage,"AURA.Core1.Scalar"+stage.upper()+"/1",host,[prev],{name:pins[name]})
            prev=stage
    mapping=["lowering-map.json",*[k for k in pins if k.endswith(".s")]]
    add("lowering","AURA.Core1.StructuredLowering/1",host,[prev],{k:pins[k] for k in mapping})
    add("objects","ELF64-x86-64/ET_REL",{k:environment["tools"][k] for k in ("as","cc","cc1")},
        ["lowering"],{k:v for k,v in pins.items() if k.endswith(".o")},
        {"platformInputs":environment["external"],"systemHeaders":digest(canonical(reproduced["headers"]))})
    add("native-validation","AURA.Core1.NativeValidation/1",{**host,"objdump":environment["tools"]["objdump"]},
        ["sir","objects"],{k:pins[k] for k in ("native-control.json","native-machine.json")})
    add("link","ELF64-x86-64/ET_EXEC",{k:environment["tools"][k] for k in ("ld","cc","collect2","nm")},
        ["objects","native-validation"],{"runtime-link.json":pins["runtime-link.json"],"elf":manifest["artifactHash"]},
        {"hosted":environment["libraries"],"orderedObjects":reproduced["objects"]})
    return {"format":FORMAT,"baseline":BASELINE,"previousRelease":RELEASE,"project":proj,
            "abi":manifest["abi"],"environment":environment,"reproduced":reproduced,"stages":records}


def verify_ir(directory, image, manifest, source, compiler, provider, *, semantic_replay=False,
              native_replay=False, expected_id=None):
    from cli import pinned_compiler
    from structured_build import manifest_producer, resolve
    pins=manifest["intermediates"]
    ensure(all(isinstance(k,str) and Path(k).name==k and k not in (".","..") for k in pins),
           "ProvenanceIdentity","artifact names")
    ensure(set(pins)=={p.name for p in directory.iterdir()},"ProvenanceIdentity","artifact set")
    artifacts={k:directory/k for k in pins}
    for k,p in artifacts.items():
        ensure(not p.is_symlink() and p.is_file(),"ProvenanceIdentity",k)
        code = STAGE.get(k,"ObjectIdentity" if k.endswith(".o") else "SourceIdentity" if k.startswith("input-") else "LoweringIdentity")
        match(p,pins[k],code)
    match(image,manifest["artifactHash"],"ELFIdentity")
    resolved=verify_sources(source,artifacts,manifest)
    ensure(resolved==json_file(artifacts["resolved.cj1"],"SourceIdentity"),"SourceIdentity","resolved.cj1")
    if source is not None:
        from core1_profile import read_project_with_size
        document,profile,size=read_project_with_size(source)
        ensure(profile=="Core1","SourceIdentity","reader profile")
        admitted,module_pins=resolve(document,source.resolve().parent,size)
        if {"id":"library-modules","version":1} in document["project"]["requires"]:
            from system_modules import replay
            admitted=replay(admitted,artifacts)
        ensure(admitted==resolved and {"project":file_hash(source),**module_pins}==manifest["sourceFiles"],
               "SourceIdentity","replayed reader and module resolution")
    project=resolved["project"]
    for name in ("entry","abi","catalogs","requires","profileVersion"):
        ensure(manifest[name]==project[name],"ProvenanceIdentity",name)
    ensure(manifest["project"]==project["id"],"ProvenanceIdentity","project")
    ensure(manifest["target"]=="linux-x86_64-sysv","ProvenanceIdentity","target")
    native,producer=pinned_compiler(compiler,resolved)
    ensure(manifest["compiler"]==manifest_producer(producer),"CompilerIdentity","native policy")
    graph=json_file(artifacts["provenance.json"],"ProvenanceIdentity")
    env=graph["environment"]
    verify_environment(env,native,provider)
    for name,pin in manifest["catalogHashes"].items():
        ensure(env["repo"].get("catalog/"+name+".json")==pin,"CompilerIdentity",name)
    ensure(set(manifest["catalogHashes"])==set(project["catalogs"]),"CompilerIdentity","catalogs")
    link=json_file(artifacts["runtime-link.json"],"LinkIdentity")
    for name,pin in link["sources"].items():
        ensure(any(env["repo"].get(prefix+name)==pin for prefix in ("runtime/","native/core1-compiler/")),
               "RuntimeIdentity",name)
    for name,pin in link["tools"].items():
        ensure(env["tools"].get(name)==pin["hash"],"CompilerIdentity",name)
    inspection=link.get("inspectionArtifacts",{})
    ensure(set(link["objectHashes"])|{name for name in inspection if name.endswith(".o")}
           =={name for name in pins if name.endswith(".o")},
           "ObjectIdentity","complete set of linked objects")
    for name,pin in inspection.items():
        ensure(pins.get(name)==pin,"ObjectIdentity",name)
    ensure(link["artifactHash"]==manifest["artifactHash"],"ELFIdentity","link")
    for name,pin in link["objectHashes"].items():
        ensure(pins.get(name)==pin,"ObjectIdentity",name)
    ensure(env["libraries"]==link.get("hostedInputs",{}),"RuntimeIdentity","hosted inputs")
    plan=json_file(artifacts["semantic-plan.json"],"SemanticIdentity")
    if "module-identity.json" in artifacts:
        from system_modules import verify_contracts
        verify_contracts(plan,json_file(artifacts["module-identity.json"],"SourceIdentity"))
    sir=json_file(artifacts["sir.json"],"SIRIdentity")
    from consistency_semantic import sir as semantic_contract
    has_control = "sh2-module.json" in artifacts
    ensure(has_control == ("sh2Control" in manifest), "SH2ControlIdentity", "control receipt")
    indexed = "sh3Index" in manifest
    ensure(indexed == ("sh3-index.json" in artifacts) == ("sh3-definitions.json" in artifacts)
           and not (indexed and has_control), "SH3ReceiptIdentity", "definition index artifacts")
    if indexed:
        from sh3_control import verify_receipt
        receipt = json_file(artifacts["sh3-index.json"],"SH3ReceiptIdentity")
        ensure(receipt["result"] == json_file(artifacts["sh3-definitions.json"],"SH3IndexIdentity"),
               "SH3IndexIdentity","definition index result")
        replayed = verify_receipt(receipt,artifacts,manifest,resolved,native,replay=semantic_replay)
        if semantic_replay:
            ensure(replayed == plan,"SemanticIdentity","replayed native index admission")
    elif has_control:
        from sh2_control import verify_receipt
        replayed = verify_receipt(json_file(artifacts["sh2-module.json"], "SH2ControlIdentity"),
                                  artifacts, manifest, resolved, native, replay=semantic_replay)
        if semantic_replay:
            ensure(replayed == plan, "SemanticIdentity", "replayed SH2 admission")
    elif semantic_replay:
        from structured_build import analyze
        ensure(analyze(resolved,native)==plan,"SemanticIdentity","replayed admission")
    ensure(sir==semantic_contract(plan),"SIRIdentity","semantic contract")
    if native_replay:
        from consistency_link import reproduce
        from consistency_native import verify
        from structured_backend import compile_native
        observed=verify(directory,plan,sir,image)
        ensure(observed==link["consistency"],"LinkIdentity","native validation receipt")
        # Reissue the admitted plan through the installed emitter. This also
        # covers startup, data definitions and ABI thunks outside structured.o.
        with TemporaryDirectory(prefix="aura-emitter-replay-") as tmp:
            fresh,receipt,artifacts=compile_native(plan,Path(tmp),provider,sir=sir)
            for name,path in artifacts.items():
                match(path,pins[name],STAGE.get(name,"ObjectIdentity" if name.endswith(".o") else "LoweringIdentity"))
            ensure(receipt==link,"LinkIdentity","replayed native receipt")
            match(fresh,manifest["artifactHash"],"ELFIdentity")
        rebuilt=reproduce(plan,directory,link,image)
        ensure(rebuilt==graph["reproduced"],"LinkIdentity","independent reconstruction")
    else:
        for path,pin in graph["reproduced"]["headers"].items():
            match(path,pin,"RuntimeIdentity")
    expected=chain(pins,manifest,env,graph["reproduced"])
    ensure(expected==graph,"ProvenanceIdentity","stage chain")
    ensure(manifest["consistency"]=={"release":"R16/1","provenance":pins["provenance.json"],
           "previous":RELEASE,"root":graph["stages"]["link"]["id"]},"ProvenanceIdentity","release root")
    computed=digest(DOMAIN+canonical({k:v for k,v in manifest.items() if k!="buildID"}))
    ensure(computed==manifest["buildID"],"BuildIdentity","program build",computed,manifest["buildID"])
    if expected_id is not None:
        ensure(expected_id==computed,"BuildIdentity","expected release",expected_id,computed)
    return {"status":"Accepted","stage":"verify","buildID":computed,"artifactHash":manifest["artifactHash"],
            "root":graph["stages"]["link"]["id"],"stages":list(graph["stages"]),"diagnostics":[]}


def publish_verified(output, image, manifest, artifacts, source, compiler, provider):
    from publication import publish
    for name,path in artifacts.items():
        code=STAGE.get(name,"ObjectIdentity" if name.endswith(".o") else "SourceIdentity" if name.startswith("input-") else "LoweringIdentity")
        match(path,manifest["intermediates"][name],code)
    match(image,manifest["artifactHash"],"ELFIdentity")
    def validate(bundle):
        verify_ir(bundle/"ir",bundle/"image",manifest,source,compiler,provider)
    return publish(output,image,manifest,artifacts,validate=validate)


def verify_output(output,source,compiler,provider,expected_id=None):
    # Resolve the published revision once: a concurrent rebuild may switch all
    # public symlinks while this invocation is reading their former revision.
    image=output.resolve(strict=True)
    if output.is_symlink() and image.name=="image":
        ir,receipt=image.parent/"ir",image.parent/"manifest.json"
    else:
        ir,receipt=Path(str(output)+".build"),Path(str(output)+".manifest.json")
    manifest=json_file(receipt,"BuildIdentity")
    ensure("consistency" in manifest,"UnsupportedConsistencyProfile",manifest.get("format"))
    try:
        return verify_ir(ir,image,manifest,source,compiler,provider,semantic_replay=True,
                         native_replay=True,expected_id=expected_id)
    except (KeyError,TypeError,IndexError,AttributeError) as exc:
        raise Diagnostic("ProvenanceIdentity",str(exc),"consistency","semantic") from exc
