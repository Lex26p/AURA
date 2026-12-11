"""Linux entry point for Core1, its native semantic passes and the frozen backend."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT = ROOT/"build/core1/r9/compiler/core1c"
HOST_EXTENSIONS = {"target-sizes":1,"resource-results":1,"scalable-allocation":1}
R2_BUILD = "sha256:358469243a43d2abf8dcbaee817ac8362ad3b9cf30c28fd9519c9bb1abaea65d"
R3_BUILD = "sha256:649201e9d82d5fc47da45e2a39e2b96a52689ed3de8a5a4ebf80d707d7a6dc4e"
R4_BUILD = "sha256:b84a5b9ab788724d2a827060115292d7f4cc8931de15c52d11061bab5108c48a"
sys.path.insert(0,str(ROOT/"tools"))
from core1_profile import MAX_DOCUMENT_BYTES, ProfileError, generics_budget, read_project_with_size, uses_allocation, uses_generics, uses_slices, uses_tasks, uses_system, uses_flow
from frontend import Diagnostic, admit
from publication import canonical, destination, digest, file_hash, publish
import wire

SYSTEM_CAPABILITIES = {"unsafe","raw-pointers","abi-c","syscalls-linux-x64","mmio","dma","interrupts","linker-layout"}


def pinned_compiler(path, model):
    import bootstrap
    from native.stage2.identity import compiler_release
    from w5.support import Fault
    try:
        # Resolve once so concurrent publication cannot change the executable after admission.
        image = path.resolve(strict=True)
        sidecar = image.parent/"manifest.json" if path.is_symlink() else Path(str(path)+".manifest.json")
        manifest = json.loads(sidecar.read_bytes())
        without_id = {k:v for k,v in manifest.items() if k!="buildID"}
        version = manifest["compilerVersion"]
        if version == "R2/1":
            correct_inputs = manifest["buildID"] == R2_BUILD
        elif version == "R3/1":
            correct_inputs = manifest["buildID"] == R3_BUILD
        elif version == "R4/1":
            correct_inputs = manifest["buildID"] == R4_BUILD
        elif version == "R5/1":
            correct_inputs = manifest["buildID"] == bootstrap.R5_BUILD
        elif version == "R6/1":
            correct_inputs = manifest["buildID"] == bootstrap.R6_BUILD
        elif version == "R7/1":
            correct_inputs = manifest["buildID"] == bootstrap.R7_BUILD
        else:
            expected_producer = {"compilerVersion":"R7/1","buildID":bootstrap.R7_BUILD,
                                 "artifactHash":bootstrap.R7_IMAGE,"hostArchive":bootstrap.R7_HOST_SHA,
                                 "releasePackage":bootstrap.R7_PACKAGE_SHA}
            correct_inputs = (version == "R9/1" and manifest["producer"]==expected_producer and
                              manifest["buildID"]==bootstrap.R9_BUILD and manifest["artifactHash"]==bootstrap.R9_IMAGE and
                              manifest["inputs"] == {p.name:file_hash(p) for p in bootstrap.sources()})
        ok = (manifest["format"]=="AURA.Core1.CompilerBuild/1"
              and correct_inputs and manifest["implementationProfile"]==("Core0 RC1 + Core1/1" if version in ("R6/1","R7/1","R9/1") else "Core0 RC1")
              and manifest["targetLanguageProfile"]=="Core1/1"
              and manifest["artifactHash"]==file_hash(image)
              and manifest["buildID"]==digest(b"aura:core1-compiler:build:1\0"+canonical(without_id))
              and manifest["bootstrap"]==compiler_release(bootstrap.STAGE2))
        if not ok:
            raise ValueError("inconsistent identity or hash")
        available = manifest.get("capabilities", {"closed-sums":1})
        if version=="R9/1":
            available = {**available,**HOST_EXTENSIONS,"structured-places":1,"data-model":1,"memory-regions":1,
                         "system-machine":1,"execution-model":1,"library-modules":1,"nominal-generics":1,"scalar-fp":1}
        for requested in model["project"]["requires"]:
            if available.get(requested["id"]) != requested["version"]:
                raise Diagnostic("UnsupportedCompilerCapability",requested["id"]+"/1","bootstrap","frontend")
        return image, manifest
    except (KeyError,TypeError,ValueError,OSError,Fault) as exc:
        raise Diagnostic("CompilerIdentity",str(exc),"bootstrap",None) from exc


def build_compiler(path):
    import bootstrap
    target = destination(path)
    with tempfile.TemporaryDirectory(prefix=".core1-compiler-",dir=target.parent) as temp:
        work = Path(temp)
        image,manifest = bootstrap.produce(work)
        accepted=json.loads((ROOT/"evidence/core1/r9-compiler.manifest.json").read_bytes())
        objects=lambda m:{key:unit["object"] for key,unit in m["unitReceipts"].items()}
        if (file_hash(image)!=bootstrap.R9_IMAGE or objects(manifest)!=objects(accepted)
                or manifest["inputs"]!=accepted["inputs"] or manifest["producer"]!=accepted["producer"]):
            raise Diagnostic("CompilerIdentity","rebuild differs from the accepted R9 producer","bootstrap",None)
        published=install_producer(target)
        published["localRebuild"]={"buildID":manifest["buildID"],"artifactHash":file_hash(image),
                                   "verifiedUnits":sorted(manifest["unitReceipts"])}
        return published


def install_producer(path):
    """Provision the verified native producer on first use, including its original receipts."""
    import bootstrap
    from zipfile import ZipFile
    package=ROOT/"evidence/core1/r9-products.zip"
    if file_hash(package)!=bootstrap.R9_PACKAGE_SHA:
        raise Diagnostic("CompilerIdentity","R9 release archive checksum","bootstrap",None)
    target=destination(path)
    with tempfile.TemporaryDirectory(prefix=".r9-release-",dir=target.parent) as tmp, ZipFile(package) as archive:
        work=Path(tmp)
        image=work/"core1c"
        image.write_bytes(archive.read("compiler/core1c"))
        raw=archive.read("compiler/core1c.manifest.json")
        manifest=json.loads(raw)
        if (file_hash(image)!=bootstrap.R9_IMAGE or manifest["buildID"]!=bootstrap.R9_BUILD
                or raw!=(ROOT/"evidence/core1/r9-compiler.manifest.json").read_bytes()):
            raise Diagnostic("CompilerIdentity","R9 producer image or manifest","bootstrap",None)
        receipts={}
        for member in archive.namelist():
            if member.startswith("compiler/bootstrap/"):
                name=Path(member).name
                receipts[name]=work/name
                receipts[name].write_bytes(archive.read(member))
        return publish(target,image,manifest,receipts)


def run_backend(source,image,report,store=None):
    args = ["sh",ROOT/"tools/core0-stage2","build",source,"--output",image,"--clean","--diagnostics",report]
    if store is not None:
        args += ["--store",store]
    child = subprocess.run(args,capture_output=True)
    if not report.exists():
        detail = (child.stderr or child.stdout).decode(errors="replace")[:1200]
        raise Diagnostic("BackendUnavailable",detail,"backend","sir")
    result = json.loads(report.read_bytes())
    if (child.returncode or result.get("status")!="Accepted") and store is None:
        raise Diagnostic("BackendRejected",{"stage":result.get("failedStage"),
                         "diagnostics":result.get("diagnostics",[])},"backend","sir")
    return result


def checked_backend(work,producer,sir_file,lowered):
    from native.driver.toolchain import build_id, validation_id
    program, report = work/"program",work/"stage2.json"
    checked = run_backend(lowered,program,report)
    w5_path = work/"program.manifest.json"
    w5 = json.loads(w5_path.read_bytes())
    expected = producer["bootstrap"]
    if (checked["compiler"]!=expected or w5["components"]["stage2"]!=expected
            or checked["adapterAudit"]["pythonProducerCalls"]!=0 or checked["adapterAudit"]["nativeLibraryLoads"]!=0
            or any(s!="Accepted" for s in checked["stages"].values())
            or file_hash(program)!=w5["artifactHash"] or checked["artifactHash"]!=w5["artifactHash"]
            or build_id(w5)!=w5["buildID"] or validation_id(w5)!=w5["validationID"]
            or checked["buildID"]!=w5["buildID"] or checked["validationID"]!=w5["validationID"]):
        raise Diagnostic("BackendIdentity","inconsistent backend receipt","elf","backend")
    ir = work/"program.build"
    artifacts = {"module.sir":sir_file,"carrier.cj1":lowered,"backend.manifest.json":w5_path}
    for name in ("module.sir","module.oir","module.mir","module.s","elf-validation.json"):
        if file_hash(ir/name)!=w5["intermediates"][name]:
            raise Diagnostic("BackendIdentity",name,"elf","backend")
        artifacts["backend.sir" if name=="module.sir" else name] = ir/name
    if json.loads((ir/"sources.json").read_bytes()) != [json.loads(lowered.read_bytes())]:
        raise Diagnostic("BackendIdentity","carrier source capture","elf","backend")
    return program,ir,w5,expected,checked,artifacts


def build_program(model,output,compiler,work,provider_path=None,script_path=None,library_receipt=None,source_files=None,source_path=None,control=None):
    import bootstrap
    import carrier
    if {"id":"structured-places","version":1} in model["project"]["requires"]:
        import structured_build
        machine = {"id":"system-machine","version":1} in model["project"]["requires"]
        if (provider_path and not machine) or script_path:
            raise Diagnostic("IncompatibleLinkInputs","structured-places uses explicit local modules","profile",None)
        if compiler is None and not os.path.lexists(DEFAULT):
            install_producer(DEFAULT)
        image,producer = pinned_compiler(Path(compiler or DEFAULT),model)
        return structured_build.build(model,output,work,image,producer,source_files or {},provider_path,
                                      source_path=source_path,compiler_path=Path(compiler or DEFAULT),delivery=library_receipt,control=control)
    if uses_flow(model):
        import flow_build
        if provider_path or script_path or model["project"].get("system"):
            raise Diagnostic("IncompatibleLinkInputs","R9 flow uses its declared platform adapter","profile",None)
        if compiler is None and not os.path.lexists(DEFAULT):
            install_producer(DEFAULT)
        image,producer = pinned_compiler(Path(compiler or DEFAULT), model)
        return flow_build.build(model,output,work,image,producer,checked_backend,library_receipt)
    if library_receipt is not None:
        raise Diagnostic("MissingCapability","package resolution requires data-flow/1","profile",None)
    extended = uses_generics(model)
    memory = uses_slices(model)
    allocation = uses_allocation(model)
    tasks = uses_tasks(model)
    system = uses_system(model)
    if (provider_path or script_path) and not system:
        raise Diagnostic("MissingCapability","system link inputs require an explicit system profile","profile",None)
    if system:
        import system_semantic
        system_semantic.inspect(model)
    elif tasks:
        import task_semantic
        task_semantic.inspect(model)
    elif allocation:
        import allocation_semantic
        allocation_semantic.inspect(model)
    elif memory:
        import slice_semantic
        slice_semantic.inspect(model)
    elif extended:
        import generics
        generics.inspect(model)
    else:
        concrete = admit(model)
    if compiler is None and not os.path.lexists(DEFAULT):
        install_producer(DEFAULT)
    image,producer = pinned_compiler(Path(compiler or DEFAULT), model)
    project = model["project"]
    if memory or system:
        import slice_semantic
        import slice_carrier
        if allocation:
            import allocation_semantic
            import allocation_carrier
            import allocation_link
        if tasks:
            import task_semantic
            import task_carrier
            import task_link
        if system:
            import system_carrier
            import system_link
            plan = system_semantic.analyze(model,image,generics_budget())
            carrier_source = system_carrier.encode(model,plan)
        elif tasks:
            plan = task_semantic.analyze(model,image,generics_budget())
            carrier_source = task_carrier.encode(model,plan)
        elif allocation:
            plan = allocation_semantic.analyze(model,image,generics_budget())
            carrier_source = allocation_carrier.encode(model,plan)
        else:
            plan = slice_semantic.analyze(model,image,generics_budget())
            carrier_source = slice_carrier.encode(model,plan)
        entry = plan["entry"]
        if extended:
            instances = plan["genericReceipt"]
        sir = {k:v for k,v in plan.items() if k!="genericReceipt"}
        sir.update({"format":"AURA.Core1.SIR/1","project":project})
    else:
        if extended:
            lowered_model, instances = generics.specialize(model, image, generics_budget())
            concrete = admit(lowered_model)
        types,functions,entry,public = concrete
        plan = wire.analyze(image,types,functions,entry)
        if plan["status"]!="Accepted":
            raise Diagnostic(plan["code"],{k:v for k,v in plan.items() if k not in ("code","status")},
                             "semantic","concrete-instances" if extended else "frontend")
        sir = {"format":"AURA.Core1.SIR/1","project":project,"types":plan["types"],
               "functions":[{**f,"public":public[f["id"]]} for f in plan["functions"]]}
        carrier_source = carrier.encode(project["id"],entry,plan["functions"],public)
    if extended:
        sir["genericInstances"] = [{"id": item["id"], "concrete": item["concrete"]}
                                   for item in instances["instances"]]
    sir_file,lowered = work/"core1.sir",work/"carrier.cj1"
    sir_file.write_bytes(canonical(sir))
    lowered.write_bytes(carrier_source)
    program,ir,w5,expected,checked,artifacts = checked_backend(work,producer,sir_file,lowered)
    if allocation or system:
        if system:
            program,runtime_link = system_link.link(work,ir,w5,model,plan,
                                                    provider_path=provider_path,script_path=script_path)
        elif tasks:
            program,runtime_link = task_link.link(work,ir,w5,model,plan)
        else:
            program,runtime_link = allocation_link.link(work,ir,w5,model)
        if runtime_link["artifactHash"]!=file_hash(program):
            raise Diagnostic("RuntimeLinkIdentity","final ELF hash","elf","backend")
        link_record = work/"runtime-link.json"
        link_record.write_bytes(canonical(runtime_link))
        artifacts["runtime-link.json"] = link_record
    host_sources = [HERE/name for name in (
        "cli.py","carrier.py","frontend.py","wire.py","frame_layout.py","publication.py")]
    host_sources += [ROOT/"tools/core1_profile.py",ROOT/"manifests/core1-profile.json"]
    if extended:
        import generics
        host_sources += [HERE/name for name in generics.HOST_SOURCES]
    if memory:
        host_sources += [HERE/name for name in slice_semantic.HOST_SOURCES]
        host_sources += [HERE/name for name in getattr(slice_carrier,"HOST_SOURCES",("slice_carrier.py",))]
    if allocation:
        host_sources += [HERE/name for name in allocation_semantic.HOST_SOURCES]
        host_sources += [HERE/"allocation_carrier.py",HERE/"allocation_link.py"]
    if tasks:
        host_sources += [HERE/name for name in task_semantic.HOST_SOURCES]
        host_sources += [HERE/"task_carrier.py",HERE/"task_link.py"]
    if system:
        host_sources += [HERE/name for name in system_semantic.HOST_SOURCES]
        host_sources += [HERE/name for name in system_carrier.HOST_SOURCES]
    host_hashes = {p.name:file_hash(p) for p in host_sources}
    catalog_hashes = {name:file_hash(ROOT/"catalog"/(name+".json")) for name in project["catalogs"]}
    if extended:
        machine_context = {"profile":["Core1",project["profileVersion"]],
                           "capabilities":sorted(project["requires"], key=lambda row:row["id"]),
                           "abi":project["abi"],"targetPassport":file_hash(bootstrap.ARCHIVE/"platform/linux-x64.json"),
                           "backend":expected,"compiler":producer["buildID"],"catalogs":catalog_hashes,"host":host_hashes}
        for item in instances["instances"]:
            identity = {"instance":item["id"],"dependencies":item["dependencies"],"environment":machine_context}
            item["machineKey"] = digest(b"aura:core1:machine-instance:1\0"+canonical(identity))
        instances["machineEnvironment"] = machine_context
        instance_file = work/"instances.json"
        instance_file.write_bytes(canonical(instances))
        artifacts["instances.json"] = instance_file
    manifest = {"format":"AURA.Core1.ProgramBuild/1","project":project["id"],"entry":entry,
                "languageProfile":"Core1","profileVersion":project["profileVersion"],"abi":project["abi"],
                "catalogs":project["catalogs"],"requires":project["requires"],"sourceHash":digest(canonical(model)),
                "compiler":{k:producer[k] for k in ("buildID","artifactHash","compilerVersion","implementationProfile")},
                "bootstrap":expected,"backend":{"buildID":w5["buildID"],"validationID":w5["validationID"],
                "adapterAudit":checked["adapterAudit"],"stages":checked["stages"]},
                "hostSources":host_hashes,"catalogHashes":catalog_hashes,
                "intermediates":{name:file_hash(path) for name,path in artifacts.items()},
                "artifactHash":file_hash(program)}
    if extended:
        manifest["generics"] = {"capability":"generics/1", "budget":instances["budget"],
                                "instances":[{k:item[k] for k in ("kind","id","concrete","machineKey")}
                                             for item in instances["instances"]]}
    if memory:
        manifest["slices"] = {"capability":"slices/1","checkedSIR":manifest["intermediates"]["module.sir"],
                              "physicalOIR":manifest["intermediates"]["module.oir"],
                              "physicalMIR":manifest["intermediates"]["module.mir"]}
    if allocation:
        manifest["allocation"] = {"capability":"allocation/1","runtimeLink":runtime_link,
                                  "backendImage":w5["artifactHash"]}
    if tasks:
        manifest["concurrency"] = {"capabilities":[r for r in project["requires"] if r["id"] in ("tasks","async","channels")],
                                   "producer":producer["producer"],"runtimeLink":manifest["intermediates"]["runtime-link.json"]}
    if system:
        manifest["system"] = {"capabilities":[r for r in project["requires"] if r["id"] in SYSTEM_CAPABILITIES],
                              "producer":producer["producer"],"runtimeLink":runtime_link,
                              "backendImage":w5["artifactHash"]}
    if any(cap["id"] in HOST_EXTENSIONS for cap in project["requires"]):
        manifest["hostProfile"]={"release":"R10/1","profileHash":host_hashes["core1-profile.json"],
                                 "nativeProducer":producer["buildID"],"sealedRelease":bootstrap.R9_PACKAGE_SHA}
    manifest["buildID"] = digest(b"aura:core1-program:build:1\0"+canonical(manifest))
    return publish(output,program,manifest,artifacts)


def main():
    import module_package
    parser = argparse.ArgumentParser(prog="aura")
    sub = parser.add_subparsers(dest="command",required=True)
    module_package.add_commands(sub,DEFAULT)
    compiler = sub.add_parser("build-compiler")
    compiler.add_argument("--output",type=Path,default=DEFAULT)
    build = sub.add_parser("build")
    build.add_argument("source",type=Path)
    build.add_argument("--output",type=Path,required=True)
    build.add_argument("--compiler",type=Path)
    build.add_argument("--sh2-component",type=Path,help="require the admitted SH2 observation for local map.cj1")
    build.add_argument("--sh3-index",type=Path,help="use the admitted native definition index for local map.cj1")
    build.add_argument("--lock",type=Path,help="exact dependency lock for library-modules/1")
    build.add_argument("--package-store",type=Path,help="local directory of pinned library artifacts")
    build.add_argument("--ffi-provider",type=Path,help="owner-supplied SysV object provider declaration")
    build.add_argument("--linker-script",type=Path,help="owner-supplied GNU ld layout script")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("source",type=Path)
    inspect.add_argument("--lock",type=Path)
    inspect.add_argument("--package-store",type=Path)
    verify = sub.add_parser("verify",help="verify a structured R16 product against its source and native inputs")
    verify.add_argument("output",type=Path)
    verify.add_argument("--source",type=Path,required=True)
    verify.add_argument("--compiler",type=Path,default=DEFAULT)
    verify.add_argument("--ffi-provider",type=Path)
    verify.add_argument("--build-id",help="expected build identity from a trusted release")
    args = parser.parse_args()
    if args.command=="verify":
        import bootstrap
        from consistency_gate import verify_output
        if args.compiler==DEFAULT and not os.path.lexists(DEFAULT):
            install_producer(DEFAULT)
        return verify_output(args.output,args.source.absolute(),args.compiler,args.ffi_provider,args.build_id)
    if args.command=="build-compiler":
        return build_compiler(args.output)
    if args.command=="package":
        if args.package_command=="build" and args.compiler==DEFAULT and not os.path.lexists(DEFAULT):
            install_producer(DEFAULT)
        return module_package.dispatch(args,build_program,pinned_compiler)
    if args.command=="inspect":
        model,profile,source_size = read_project_with_size(args.source)
        extra={}
        if (args.lock or args.package_store) and (profile!="Core1" or module_package.CAP not in model["project"]["requires"]):
            raise Diagnostic("MissingCapability","package resolution requires library-modules/1","profile",None)
        if profile=="Core1":
            if {"id":"structured-places","version":1} in model["project"]["requires"]:
                import structured_build
                resolved,_ = structured_build.resolve(model,args.source.resolve().parent,source_size)
                delivery=None
                if module_package.CAP in model["project"]["requires"]:
                    from system_modules import prepare,verify_contracts
                    resolved,delivery=prepare(resolved,args.lock,args.package_store)
                    extra["moduleDefinitions"]=delivery["identity"]["definitions"]
                if not os.path.lexists(DEFAULT):
                    install_producer(DEFAULT)
                image,_ = pinned_compiler(DEFAULT,model)
                plan=structured_build.analyze(resolved,image)
                if delivery is not None:
                    verify_contracts(plan,delivery["identity"])
            elif uses_flow(model):
                import flow_semantic
                if args.lock or args.package_store:
                    model,_=module_package.resolve(model,args.lock,args.package_store)
                flow_semantic.inspect(model)
            elif uses_system(model):
                import system_semantic
                system_semantic.inspect(model)
            elif uses_tasks(model):
                import task_semantic
                task_semantic.inspect(model)
            elif uses_allocation(model):
                import allocation_semantic
                allocation_semantic.inspect(model)
            elif uses_slices(model):
                import slice_semantic
                slice_semantic.inspect(model)
            elif uses_generics(model):
                import generics
                generics.inspect(model)
            else:
                admit(model)
        return {"status":"Accepted","profile":profile,"project":model["project"].get("id"),**extra}
    component = args.sh2_component if args.sh2_component is not None else os.environ.get("AURA_SH2_COMPONENT")
    if args.sh3_index is not None:
        if component is not None:
            raise Diagnostic("IncompatibleIndexMode","choose one local module producer","profile",None)
        from sh3_control import ModuleIndex
        control = ModuleIndex(args.sh3_index)
    elif component is not None:
        from sh2_control import ModuleControl
        control = ModuleControl(component)
    else:
        return build_source(args)
    try:
        return build_source(args,control)
    except (Diagnostic,ProfileError) as exc:
        exc.context = {**getattr(exc,"context",{}),control.diagnostic_prefix.lower()+"Invocation":control.invocation}
        raise


def build_source(args,control=None):
    import module_package
    output = destination(args.output)
    if output.resolve()==args.source.resolve():
        raise Diagnostic("OutputConflict",str(output),"publish",None)
    with tempfile.TemporaryDirectory(prefix=".r2-build-",dir=output.parent) as temp:
        work = Path(temp)
        source = work/"source.cj1"
        try:
            with args.source.open("rb") as stream:
                source.write_bytes(stream.read(MAX_DOCUMENT_BYTES+1))
        except OSError as exc:
            raise ProfileError("InvalidCJ1","cannot read input file","frontend") from exc
        model,profile,source_size = read_project_with_size(source)
        if control is not None:
            if profile!="Core1" or {"id":"structured-places","version":1} not in model["project"]["requires"]:
                raise Diagnostic(control.diagnostic_prefix+"Profile","structured Core1 required","profile",None)
        if profile=="Core0":
            if args.lock is not None or args.package_store is not None:
                raise Diagnostic("MissingCapability","package resolution requires library-modules/1","profile",None)
            if args.ffi_provider or args.linker_script:
                raise Diagnostic("MissingCapability","Core0 does not request system link inputs","profile",None)
            # The archived driver sees the original pinned bytes and resolves
            # dependencies in the original store. Its own manifest stays intact.
            report = work/"diagnostics.json"
            program = work/"program"
            receipt = run_backend(source,program,report,args.source.resolve().parent)
            if receipt.get("status")!="Accepted":
                return {**receipt,"published":False}
            manifest = json.loads((work/"program.manifest.json").read_bytes())
            artifacts = {p.name:p for p in (work/"program.build").iterdir() if p.is_file()}
            return {**receipt,**publish(output,program,manifest,artifacts)}
        resolution = None
        if {"id":"structured-places","version":1} in model["project"]["requires"]:
            import structured_build
            libraries=module_package.CAP in model["project"]["requires"]
            if args.linker_script or not libraries and (args.lock or args.package_store):
                raise Diagnostic("IncompatibleLinkInputs","structured-places uses explicit local modules","profile",None)
            resolved,sources = structured_build.resolve(model,args.source.resolve().parent,source_size,output,control=control)
            if control is not None and libraries:
                detail = "SH2 observes local structured modules" if control.manifest_key=="sh2Control" else "local structured modules required"
                raise Diagnostic(control.diagnostic_prefix+"Profile", detail,"profile",None)
            if libraries:
                from system_modules import prepare
                resolved,resolution=prepare(resolved,args.lock,args.package_store)
            return build_program(resolved,output,args.compiler,work,args.ffi_provider,
                                 library_receipt=resolution,source_files={"project":file_hash(source),**sources},
                                 source_path=args.source.absolute(),control=control)
        if args.lock is not None or args.package_store is not None:
            model,resolution = module_package.resolve(model,args.lock,args.package_store)
        return build_program(model,output,args.compiler,work,args.ffi_provider,args.linker_script,resolution)


def diagnostic_record(exc):
    detail=getattr(exc,"detail",str(exc))
    context=dict(getattr(exc,"context",{}))
    if isinstance(detail,dict) and "operation" in detail:
        site=str(detail["operation"])
        context.setdefault("operation",site)
        context.setdefault("definition",site.split(":body/",1)[0])
    return {"code":exc.code,"stage":exc.stage,"detail":detail,"reason":exc.code,**context}


if __name__=="__main__":
    try:
        result = main()
    except (Diagnostic,ProfileError) as exc:
        result = {"status":"Rejected","stage":exc.stage,"lastAccepted":exc.last_accepted,"published":False,
                  "diagnostics":[diagnostic_record(exc)]}
    except (MemoryError,RecursionError) as exc:
        result = {"status":"Rejected","stage":"driver","lastAccepted":None,"published":False,
                  "diagnostics":[{"code":"CompilerResourceExhausted","stage":"driver","detail":type(exc).__name__}]}
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as exc:
        result = {"status":"Rejected","stage":"driver","lastAccepted":None,"published":False,
                  "diagnostics":[{"code":"ToolFailure","stage":"driver","detail":str(exc)}]}
    print(json.dumps(result,sort_keys=True,ensure_ascii=False))
    sys.exit(0 if result.get("status")=="Accepted" else 1)
