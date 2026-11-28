"""W5 selection and comparison on one immutable, previously compiled SIR."""
from contextlib import ExitStack
from pathlib import Path
import tempfile
from time import perf_counter_ns

from w4 import codegen
from w5 import driver
from w5.support import Fault
from w7 import runner
from native.frontend.config import binding
from .api import Backend, Problem


def selected_build(build,project,target,front,options,mode,stats):
    sir=driver.compile_result(front)
    def pinned(candidate):
        if candidate is not front:
            raise Problem("SnapshotMismatch","W5 handoff for selected backend")
        return sir

    def native(destination,backend):
        with ExitStack() as selected:
            selected.enter_context(binding(driver,"compile_result",pinned))
            selected.enter_context(binding(driver,"build_oir",backend.oir))
            selected.enter_context(binding(driver,"build_mir",backend.mir))
            def render(result):
                text=backend.assembly(result)
                # W5 independently assembles and decodes this selected text during object validation.
                def captured(model):
                    if model!=result.model():
                        raise Problem("SnapshotMismatch","MIR used by object checker")
                    return text
                selected.enter_context(binding(codegen,"emit",captured))
                return text
            selected.enter_context(binding(driver,"assembly",render))
            start=perf_counter_ns()
            try:
                return build(project,destination,**options)
            finally:
                stats["nativeW5Ns"]=perf_counter_ns()-start

    if mode=="native":
        with Backend(stats=stats) as backend:
            return native(target,backend)

    with binding(driver,"compile_result",pinned):
        baseline=build(project,target,**options)
    comparison={"inputSIR":sir.sir_hash}
    stats["comparison"]=comparison
    try:
        with tempfile.TemporaryDirectory(prefix="aura-backend-shadow-") as name, Backend(stats=stats) as backend:
            shadow=Path(name)/"candidate"
            candidate=native(shadow,backend)
            # Reuse the independent, bounded W7 validator / execution harness for the shadow.
            verdict=runner.validate(project,shadow)
            comparison["nativeValidation"]=verdict["status"]
            comparison["nativeObserved"]=verdict.get("observed")
            comparison["nativeDiagnostics"]=verdict["diagnostics"]
            for key in ("sirHash","oirHash","mirHash","assemblyHash","objects","artifactHash"):
                comparison[key]={"equal":baseline[key]==candidate[key],"bootstrap":baseline[key],"native":candidate[key]}
            comparison["artifactsEqual"]=all(comparison[k]["equal"] for k in
                    ("sirHash","oirHash","mirHash","assemblyHash","objects","artifactHash"))
    except (Fault,Problem,ValueError,OSError,RuntimeError) as exc:
        comparison.update(nativeValidation=getattr(exc,"status","Unknown"),
                          nativeDiagnostics=[{"code":getattr(exc,"code",type(exc).__name__),"detail":str(exc)}])
    return baseline
