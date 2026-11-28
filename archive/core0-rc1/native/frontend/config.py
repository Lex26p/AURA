"""Frontend selection for the bounded Core0 compiler command."""
from contextlib import ExitStack, contextmanager, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from native.cj1 import config as integer_options
from native.cj1.qualified import ProviderError
from w1.wire import Failure
from w5 import driver
from w5.support import Fault
from w7 import cli, runner


@contextmanager
def binding(component, name, replacement):
    previous = getattr(component,name)
    setattr(component,name,replacement)
    try:
        yield
    finally:
        setattr(component,name,previous)


def selected_worker(command, mode, stats, semantic_mode="bootstrap", semantic_stats=None,
                    backend_mode="bootstrap", backend_stats=None):
    if command.command == "build" and semantic_mode == "native":
        from native.semantic.api import Session
        with Session(stats=semantic_stats) as session:
            return _selected(command, mode, stats, semantic_mode, session, semantic_stats, backend_mode,backend_stats)
    return _selected(command, mode, stats, semantic_mode, None, semantic_stats, backend_mode,backend_stats)


def _selected(command, mode, stats, semantic_mode, session, semantic_stats, backend_mode,backend_stats):
    from .api import load

    try:
        handoff = {"on_structural": session.capture} if session and mode == "native" else {}
        front = load(command.source, mode=mode, revision=command.revision, store=command.store,
                     project=command.project, stats=stats, **handoff)
    except Failure as exc:
        if exc.item["code"] in ("ResourceLimit", "ResourceLimitExceeded"):
            raise Fault(exc.item["code"],exc.item,stage="frontend",status="Unknown") from exc
        raise
    packages = front.model()["packages"]
    primary = next(package for package in packages if package["revisionID"] == front.revision)
    with TemporaryDirectory(prefix="aura-frontend-pin-") as tmp:
        store = Path(tmp)
        source = store / "source.cj1"
        output = command.output.absolute()
        raw = runner.wire(primary)
        selected_hash = stats.get("selectedSourceHash")
        if selected_hash is None:
            raise cli.Issue("MissingEvidence","captured W0 source hash","Unknown")
        if runner.sha(raw) != selected_hash:
            raise cli.Issue("SnapshotChanged","restored source differs from the captured W0 package")
        source.write_bytes(raw)
        if command.command == "validate":
            return runner.validate(source, output)

        parse = runner.parse
        build = runner.build

        def preadmission(data):
            # This binding lasts for exactly the W7 source pre-count. W6/W7 read their own evidence.
            runner.parse = parse
            if data != raw:
                raise cli.Issue("SnapshotChanged", "W7 preadmission source")
            return primary

        def build_pinned(project, target, **options):
            def open_pinned(path, scratch, revision=None, store=None):
                if Path(path) != source or revision != front.revision:
                    raise cli.Issue("SnapshotChanged", "W5 frontend handoff")
                return front
            with ExitStack() as selected:
                selected.enter_context(binding(driver,"open_project",open_pinned))
                if semantic_mode != "bootstrap":
                    from native.semantic.api import compile_result
                    def semantic_pinned(handle):
                        if handle is not front:
                            raise cli.Issue("SnapshotChanged","W2 frontend handoff")
                        return compile_result(front, mode=semantic_mode, session=session, stats=semantic_stats)
                    selected.enter_context(binding(driver,"compile_result",semantic_pinned))
                if backend_mode!="bootstrap":
                    from native.backend.provider import selected_build
                    return selected_build(build,project,target,front,options,backend_mode,backend_stats)
                return build(project,target,**options)

        with binding(runner,"parse",preadmission), binding(runner,"build",build_pinned):
            result=runner.qualify(source,output,store=store)
            if backend_mode=="compare" and "comparison" in backend_stats:
                report=backend_stats["comparison"]
                report["bootstrapValidation"]=result["status"]
                report["bootstrapObserved"]=result.get("observed")
                report["observedEqual"]=(result["status"]==report["nativeValidation"]=="Accepted"
                                         and result.get("observed")==report.get("nativeObserved"))
            return result


def run(argv):
    parser = integer_options._Options(prog="aura-core0",add_help=False,allow_abbrev=False)
    parser.add_argument("--frontend","--frontend-implementation",default="bootstrap",
                        metavar="bootstrap|native|compare",help="W1 implementation (default: bootstrap)")
    parser.add_argument("--semantic","--semantic-implementation",default="bootstrap",
                        metavar="bootstrap|native|compare",help="W2 implementation (default: bootstrap)")
    parser.add_argument("--backend","--backend-implementation",default="bootstrap",
                        metavar="bootstrap|native|compare",help="W3/W4 implementation (default: bootstrap)")
    if "-h" in argv or "--help" in argv:
        print(parser.format_help())
        return integer_options.run(["--help"])
    for name in ("frontend","semantic","backend"):
        flags = {"--"+name,"--"+name+"-implementation"}
        if sum(arg.partition("=")[0] in flags for arg in argv) > 1:
            raise ProviderError("InvalidConfiguration","repeated "+name+" selection")
    options, remaining = parser.parse_known_args(argv)
    for name in ("frontend","semantic","backend"):
        if getattr(options,name) not in ("bootstrap","native","compare"):
            raise ProviderError("InvalidConfiguration","expected bootstrap, native or compare "+name)
        if any(arg.startswith("--"+name) for arg in remaining):
            raise ProviderError("InvalidConfiguration","unknown "+name+" option")
    stats = {"mode":options.frontend}
    semantic_stats = {"mode":options.semantic}
    backend_stats={"mode":options.backend}
    with binding(cli,"worker",lambda command: selected_worker(command,options.frontend,stats,options.semantic,semantic_stats,
                                                              options.backend,backend_stats)):
        with redirect_stdout(StringIO()) as out:
            rc = integer_options.run(remaining)
    result = json.loads(out.getvalue())
    result["frontendProvider"] = stats
    result["semanticProvider"] = semantic_stats
    result["backendProvider"] = backend_stats
    print(json.dumps(result,ensure_ascii=False))
    return rc


def worker():
    return integer_options.checked(lambda:run(sys.argv[1:]))


def bounded():
    entry = "from native.frontend.config import worker; raise SystemExit(worker())"
    rc, stdout = cli.bounded([sys.executable,"-B","-c",entry,*sys.argv[1:]])
    if not stdout and rc == 2:
        return rc
    if not stdout or rc not in (0,1,2):
        raise cli.Issue("WorkerUnavailable",rc,"Unknown")
    sys.stdout.buffer.write(stdout)
    return rc


if __name__ == "__main__":
    raise SystemExit(integer_options.checked(bounded))
