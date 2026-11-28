"""Linux entry point for the R2 profile reader, native compiler and frozen backend."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DEFAULT = ROOT/"build/core1/compiler/core1c"
sys.path.insert(0,str(ROOT/"tools"))
from core1_profile import MAX_DOCUMENT_BYTES, ProfileError, read_project
from frontend import Diagnostic, admit
from publication import canonical, destination, digest, file_hash, publish
import wire


def pinned_compiler(path):
    import bootstrap
    from native.stage2.identity import compiler_release
    from w5.support import Fault
    try:
        # Resolve once so concurrent publication cannot change the executable after admission.
        image = path.resolve(strict=True)
        sidecar = image.parent/"manifest.json" if path.is_symlink() else Path(str(path)+".manifest.json")
        manifest = json.loads(sidecar.read_bytes())
        without_id = {k:v for k,v in manifest.items() if k!="buildID"}
        ok = (manifest["format"]=="AURA.Core1.CompilerBuild/1"
              and manifest["compilerVersion"]=="R2/1" and manifest["implementationProfile"]=="Core0 RC1"
              and manifest["targetLanguageProfile"]=="Core1/1"
              and manifest["artifactHash"]==file_hash(image)
              and manifest["buildID"]==digest(b"aura:core1-compiler:build:1\0"+canonical(without_id))
              and manifest["bootstrap"]==compiler_release(bootstrap.STAGE2)
              and manifest["inputs"]=={p.name:file_hash(p) for p in (bootstrap.SOURCE,bootstrap.TRANSPORT)})
        if not ok:
            raise ValueError("inconsistent identity or hash")
        return image, manifest
    except (KeyError,TypeError,ValueError,OSError,Fault) as exc:
        raise Diagnostic("CompilerIdentity",str(exc),"bootstrap",None) from exc


def build_compiler(path):
    import bootstrap
    target = destination(path)
    with tempfile.TemporaryDirectory(prefix=".r2-compiler-",dir=target.parent) as temp:
        image,manifest = bootstrap.produce(Path(temp))
        return publish(target,image,manifest)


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


def build_program(model,output,compiler,work):
    import carrier
    from native.driver.toolchain import build_id, validation_id
    types,functions,entry,public = admit(model)
    if compiler is None and not os.path.lexists(DEFAULT):
        build_compiler(DEFAULT)
    image,producer = pinned_compiler(Path(compiler or DEFAULT))
    plan = wire.analyze(image,types,functions,entry)
    if plan["status"]!="Accepted":
        raise Diagnostic(plan["code"],{k:v for k,v in plan.items() if k not in ("code","status")},
                         "semantic","frontend")
    project = model["project"]
    sir = {"format":"AURA.Core1.SIR/1","project":project,"types":plan["types"],
           "functions":[{**f,"public":public[f["id"]]} for f in plan["functions"]]}
    sir_file,lowered = work/"core1.sir",work/"carrier.cj1"
    sir_file.write_bytes(canonical(sir))
    lowered.write_bytes(carrier.encode(project["id"],entry,plan["functions"],public))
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
    manifest = {"format":"AURA.Core1.ProgramBuild/1","project":project["id"],"entry":entry,
                "languageProfile":"Core1","profileVersion":project["profileVersion"],"abi":project["abi"],
                "catalogs":project["catalogs"],"requires":project["requires"],"sourceHash":digest(canonical(model)),
                "compiler":{k:producer[k] for k in ("buildID","artifactHash","compilerVersion","implementationProfile")},
                "bootstrap":expected,"backend":{"buildID":w5["buildID"],"validationID":w5["validationID"],
                "adapterAudit":checked["adapterAudit"],"stages":checked["stages"]},
                "hostSources":{p.name:file_hash(p) for p in (
                    HERE/"cli.py",HERE/"carrier.py",HERE/"frontend.py",HERE/"wire.py",HERE/"frame_layout.py",
                    HERE/"publication.py",ROOT/"tools/core1_profile.py",ROOT/"manifests/core1-profile.json")},
                "catalogHashes":{name:file_hash(ROOT/"catalog"/(name+".json")) for name in project["catalogs"]},
                "intermediates":{name:file_hash(path) for name,path in artifacts.items()},
                "artifactHash":file_hash(program)}
    manifest["buildID"] = digest(b"aura:core1-program:build:1\0"+canonical(manifest))
    return publish(output,program,manifest,artifacts)


def main():
    parser = argparse.ArgumentParser(prog="aura")
    sub = parser.add_subparsers(dest="command",required=True)
    compiler = sub.add_parser("build-compiler")
    compiler.add_argument("--output",type=Path,default=DEFAULT)
    build = sub.add_parser("build")
    build.add_argument("source",type=Path)
    build.add_argument("--output",type=Path,required=True)
    build.add_argument("--compiler",type=Path)
    inspect = sub.add_parser("inspect")
    inspect.add_argument("source",type=Path)
    args = parser.parse_args()
    if args.command=="build-compiler":
        return build_compiler(args.output)
    if args.command=="inspect":
        model,profile = read_project(args.source)
        if profile=="Core1":
            admit(model)
        return {"status":"Accepted","profile":profile,"project":model["project"].get("id")}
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
        model,profile = read_project(source)
        if profile=="Core0":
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
        return build_program(model,output,args.compiler,work)


if __name__=="__main__":
    try:
        result = main()
    except (Diagnostic,ProfileError) as exc:
        result = {"status":"Rejected","stage":exc.stage,"lastAccepted":exc.last_accepted,"published":False,
                  "diagnostics":[{"code":exc.code,"stage":exc.stage,"detail":getattr(exc,"detail",str(exc))}]}
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError) as exc:
        result = {"status":"Rejected","stage":"driver","lastAccepted":None,"published":False,
                  "diagnostics":[{"code":"ToolFailure","stage":"driver","detail":str(exc)}]}
    print(json.dumps(result,sort_keys=True,ensure_ascii=False))
    sys.exit(0 if result.get("status")=="Accepted" else 1)
