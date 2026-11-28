"""Whole-compiler modes for the existing Linux AURA command."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory

from w5 import elf
from w5.publish import locations
from w5.support import ROOT, Fault, bounded, check, parse, sha, wire
from w6.common import Issue, Snapshot
from w6.evidence import publish as publish_report
from w7 import cli as w7cli

from .compare import build_bootstrap, compare
from .pipeline import Inputs, build_native
from .stages import normalize_error
from .toolchain import inspect_release


def arguments(argv):
    parser = argparse.ArgumentParser(prog="aura", description="AURA Core0 integrated compiler")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("build","validate"):
        sub = commands.add_parser(name)
        sub.add_argument("source", type=Path)
        sub.add_argument("--output", type=Path, help="ELF and base name for its evidence")
        sub.add_argument("--compiler", choices=("bootstrap","native","compare"),
                         help="build producer (default set by the owner in manifests/native-driver.json)")
        sub.add_argument("--target", default="linux-x64")
        sub.add_argument("--profile", default="core0")
        sub.add_argument("--project")
        sub.add_argument("--revision")
        sub.add_argument("--store", type=Path)
        if name == "build":
            sub.add_argument("--cache", type=Path, help="retain and revalidate accepted OIR across invocations")
            sub.add_argument("--metrics", type=Path)
            sub.add_argument("--diagnostics", type=Path)
            sub.add_argument("--keep-intermediates", action="store_true", help="integrated builds always retain evidence")
            sub.add_argument("--reproducible", action="store_true", help="select the default reproducible profile")
            for kind in ("sir","oir","mir","asm","object"):
                sub.add_argument("--emit-" + kind, action="store_true", help=argparse.SUPPRESS)
    for name in ("inspect","run","verify-build"):
        sub = commands.add_parser(name)
        sub.add_argument("path",type=Path)
        if name != "inspect":
            sub.add_argument("--build-id")
            sub.add_argument("--revision")
    return parser.parse_args(argv)


def inspect(path):
    raw = bounded(path)
    if raw.startswith(b"\x7fELF"):
        info = (elf.inspect_object if raw[16:18] == b"\x01\x00" else elf.inspect_image)(raw)
        return {"status":"Accepted","scope":"ELF structure","sha256":sha(raw),**info}
    data = parse(raw)
    check(isinstance(data,dict),"InvalidEvidence","expected an AURA artifact object")
    fields = ("format","project","revision","root","sirHash","oirHash","mirHash","assemblyHash","buildID",
              "validationID","artifactHash","compiler","schemaVersions")
    return {"status":"Accepted","scope":"metadata","sha256":sha(raw),**{k:data[k] for k in fields if k in data}}


def native_bundle(output):
    m = parse(bounded(locations(output)[1]))
    return m["compiler"] != "AURA.W5/1"


def verify(output, build_id=None, revision=None):
    manifest = parse(bounded(locations(output)[1]))
    if manifest["compiler"] == "AURA.Stage1/W8.9":
        from native.frontend.config import binding
        from native.driver import toolchain
        from native.stage1.identity import compiler_release
        producer = compiler_release(ROOT / "evidence/bootstrap/w8.9/aura-stage1")
        # The existing independent W8.8 validators consume the saved SIR, OIR,
        # MIR and machine evidence. Only the expected producer identity changes.
        with (binding(toolchain,"PRODUCER",manifest["compiler"]),
              binding(toolchain,"component_versions",lambda: {"stage1":producer})):
            return inspect_release(output,expected_build_id=build_id,expected_revision=revision)
    if manifest["compiler"] != "AURA.W5/1":
        return inspect_release(output,expected_build_id=build_id,expected_revision=revision)
    from w5.verification import verify_build
    return verify_build(locations(output)[1],expected_build_id=build_id,expected_revision=revision)


def selected_mode(args):
    if args.compiler is not None:
        return args.compiler
    registry = parse(bounded(ROOT / "manifests/native-driver.json"))
    mode = registry["activeImplementation"]
    check(mode in ("bootstrap","native","compare"), "InvalidConfiguration", "registered default compiler")
    return mode


def report_destinations(args, output):
    folder, manifest = locations(output)
    reserved = {args.source.resolve(),output.resolve(),manifest.resolve()}
    reports = [p.resolve() for p in (args.metrics,args.diagnostics) if p]
    check(len(reports) == len(set(reports)) and all(
        p not in reserved and not p.is_relative_to(folder.resolve()) and
        (not args.cache or not p.is_relative_to(args.cache.resolve())) for p in reports),
        "OutputConflict","report would replace a compiler input, witness or another output")


def save_reports(args, output, result):
    if args.metrics:
        metrics = result.get("metrics") or {k:result[k].get("metrics") for k in ("native","bootstrap") if k in result}
        publish_report(args.metrics,metrics)
    if args.diagnostics:
        publish_report(args.diagnostics,result)
    elif result["status"] != "Accepted":
        folder = output.with_name(output.name + ".failures")
        check(not folder.is_symlink(),"OutputConflict","redirected diagnostics directory")
        path = folder / (sha(wire(result))[7:] + ".json")
        if path.exists():
            check(not path.is_symlink() and bounded(path) == wire(result),"OutputConflict","diagnostic receipt")
        else:
            publish_report(path,result)
        result["diagnosticFile"] = str(path)


def execute(args, checkpoint=None):
    if args.command == "inspect":
        return inspect(args.path)
    if args.command == "verify-build":
        suffix = ".manifest.json"
        check(args.path.name.endswith(suffix),"InvalidManifest","expected an ELF manifest")
        return verify(args.path.with_name(args.path.name[:-len(suffix)]),args.build_id,args.revision)
    if args.command == "run":
        sidecar = locations(args.path)[1]
        with TemporaryDirectory(prefix="aura-run-proof-") as temp:
            argv = ["verify-build",str(sidecar)]
            for flag,value in (("--build-id",args.build_id),("--revision",args.revision)):
                if value is not None:
                    argv.extend([flag,value])
            rc, raw = w7cli.bounded([sys.executable,"-B","-m","native.driver.cli",
                                     "--worker",str(Path(temp)/"progress.json"),*argv])
        if not raw or rc not in (0,1,2):
            raise Issue("WorkerUnavailable",rc,"Unknown")
        proof = json.loads(raw)
        if proof["status"] != "Accepted":
            return proof
        with args.path.open("rb") as stream:
            check(sha(stream.read()) == proof["artifactHash"], "ArtifactHashMismatch", "opened executable")
            signal.signal(signal.SIGPIPE, signal.SIG_DFL)
            os.execve(stream.fileno(),[str(args.path)],os.environ.copy())
    output = (args.output or Path("build")/args.source.stem).absolute()
    with ExitStack() as resources:
        inputs = Inputs(args, resources)
        if args.command == "validate":
            from w7.runner import validate
            is_native = native_bundle(output)
            if args.compiler in ("native","bootstrap"):
                check(is_native == (args.compiler == "native"),"ProducerMismatch",args.compiler)
            if is_native:
                from .control import Controller
                from .stages import Stages
                with Controller(args.target,args.profile) as ctrl, Stages(inputs.pin()) as stages:
                    check(ctrl.verdict != "Rejected","UnsupportedProfile",[args.target,args.profile])
                    front = stages.frontend()
                snapshot = Snapshot()
                manifest = parse(snapshot.read(locations(output)[1]))
                result = verify(output,revision=front.revision,build_id=manifest["buildID"])
                check(sha(wire(front.model()["packages"])) == manifest["sourceHash"]
                      and (front.project,front.root) == (result["project"],result["root"])
                      and result["validationID"] == manifest["validationID"],
                      "SnapshotMismatch","selected validation source")
                snapshot.confirm()
                return result
            if args.project or args.store or args.source.is_dir():
                from native.frontend.reference import reference
                from w5.inputs import restore
                primary = reference(inputs.pin())
                folder = Path(resources.enter_context(TemporaryDirectory()))
                source = restore(primary.model()["packages"],primary.revision,folder)
            else:
                source = args.source
            if args.revision:
                check(parse(bounded(source))["revisionID"] == args.revision,"SelectedRevision",args.revision)
            return validate(source,output)
        args.compiler = selected_mode(args)
        if args.compiler == "native":
            return build_native(inputs, output, checkpoint)
        if args.compiler == "compare":
            return compare(inputs, output, checkpoint)
        return build_bootstrap(inputs, output)


def interrupted(checkpoint, error, args):
    code = getattr(error,"code","WorkerUnavailable")
    detail = getattr(error,"detail",str(error))
    result = {"mode":getattr(args,"compiler",None)}
    if checkpoint.is_file():
        from .control import Controller
        result = parse(bounded(checkpoint))
        with Controller(args.target,args.profile) as ctrl:
            while (stage := ctrl.next()) is not None:
                if result["stages"][stage] != "Accepted":
                    ctrl.finish(stage,"Unknown")
                    break
                ctrl.finish(stage)
            result.update(stages=ctrl.statuses(),lastAccepted=ctrl.last_accepted)
        current = next((k for k,v in result["stages"].items() if v == "Unknown"),"supervisor")
    else:
        current = "supervisor"
    result.update(status="Unknown",diagnostics=[{"stage":current,"code":code,"detail":detail}])
    return result


def invoke(argv, checkpoint=None):
    args = arguments(argv)
    output = None
    try:
        if args.command == "build":
            destination = (args.output or Path("build")/args.source.stem).absolute()
            report_destinations(args,destination)
            output = destination
        if checkpoint is not None or args.command in ("run","inspect"):
            result = execute(args,checkpoint)
        else:
            with TemporaryDirectory(prefix="aura-control-") as temp:
                progress = Path(temp)/"progress.json"
                try:
                    rc, raw = w7cli.bounded([sys.executable,"-B","-m","native.driver.cli","--worker",str(progress),*argv])
                    if rc not in (0,1,2) or not raw:
                        code = "ResourceLimit" if rc in (-signal.SIGXCPU,-signal.SIGKILL) else "WorkerUnavailable"
                        raise Issue(code,rc,"Unknown")
                    result = json.loads(raw)
                except Issue as error:
                    result = interrupted(progress,error,args)
    except Exception as exc:
        status, diag = normalize_error(exc,getattr(exc,"stage",args.command))
        result = {"status":status,"diagnostics":[diag]}
    if checkpoint is None and output is not None:
        try:
            save_reports(args,output,result)
        except (Fault,Issue,OSError) as exc:
            _, diagnostic = normalize_error(exc,"diagnostic-publication")
            result.setdefault("diagnostics",[]).append(diagnostic)
            if result["status"] == "Accepted":
                result["status"] = "Unknown"
    print(json.dumps(result,ensure_ascii=False))
    return {"Accepted":0,"Rejected":1,"Unknown":2}[result["status"]]


if __name__ == "__main__":
    worker = sys.argv[1:2] == ["--worker"]
    raise SystemExit(invoke(sys.argv[3:] if worker else sys.argv[1:], Path(sys.argv[2]) if worker else None))
