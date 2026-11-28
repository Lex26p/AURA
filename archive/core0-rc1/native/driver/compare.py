"""Bootstrap reference and two-producer comparison on a single immutable selection."""
from contextlib import ExitStack
from collections import Counter
from dataclasses import replace
from pathlib import Path
import resource
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from native.frontend.config import binding
from native.frontend.reference import reference
from w5 import driver
from w5 import elf
from w5.publish import publish
from w5.support import Fault, bounded, sha
from w6.harness import run
from w7.runner import admission

from .pipeline import build_native, elapsed
from .stages import normalize_error


def build_bootstrap(inputs, output):
    started = perf_counter_ns()
    stage_times, stats = {}, {}
    tool_times = {"as":0.0, "ld":0.0}
    stage = "pin"

    def timed(name, function):
        def measure(*args, **kwargs):
            nonlocal stage
            stage = name
            begin = perf_counter_ns()
            try:
                return function(*args, **kwargs)
            finally:
                stage_times[name] = elapsed(begin)
        return measure

    def open_pinned(*unused):
        front = reference(pin)
        admission(front.model()["packages"])
        return front

    try:
        pin = timed("pin", inputs.pin)()
        with ExitStack() as bindings:
            for attr, name, worker in (
                ("open_project","frontend",open_pinned), ("compile_result","semantic",driver.compile_result),
                ("build_oir","oir",driver.build_oir), ("build_mir","mir",driver.build_mir),
                ("assembly","backend",driver.assembly)):
                bindings.enter_context(binding(driver, attr, timed(name, worker)))
            tool = driver.tool
            def measured_tool(argv, *args, **kwargs):
                begin = perf_counter_ns()
                try:
                    return tool(argv, *args, **kwargs)
                finally:
                    if argv[0] in tool_times:
                        tool_times[argv[0]] += elapsed(begin)
            bindings.enter_context(binding(driver, "tool", measured_tool))
            options = inputs.options
            m = driver.build(options.source, output, target=options.target, profile=options.profile,
                             keep_intermediates=True, metrics=stats)
        stage_times.update({name:round(stats[key],3) for name,key in
                            (("assemble","assemblerMs"),("link","linkerMs"),("platformValidation","validationMs"))})
        return {"status":"Accepted","mode":"bootstrap","elf":str(output),"diagnostics":[],
                **{key:m[key] for key in ("project","revision","root","buildID","artifactHash")},
                "metrics":{"stageMs":stage_times,"externalToolMs":tool_times,
                           "totalMs":elapsed(started),"elfBytes":output.stat().st_size,
                           "peakCompilerKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}}
    except Exception as exc:
        status, diagnostic = normalize_error(exc, getattr(exc,"stage",stage))
        return {"status":status,"mode":"bootstrap","diagnostics":[diagnostic]}


def observed(image):
    result = run(image, mode="packets")
    if result["signal"] is not None:
        raise Fault("NativeSignal", result["signal"], stage="execution")
    return {"exitCode":result["exitCode"],"stdoutHex":result["stdout"].hex(),"stderrHex":result["stderr"].hex(),
            "packetsHex":[packet.hex() for packet in result["packets"]]}


def artifacts(output, manifest):
    def read(name):
        return bounded(output.with_name(output.name + ".build") / name)
    return {"sir":read("module.sir"), "oir":read("module.oir"), "mir":read("module.mir"),
            "assembly":read("module.s"), "module.o":read("module.o"),
            **{name:read(name) for name in manifest["objectOrder"]}, "elf":bounded(output)}


def build_symbol_only(native_bytes, bootstrap_bytes, native_id, bootstrap_id, kind):
    old, new = "aura_build_" + native_id[7:], "aura_build_" + bootstrap_id[7:]
    if native_bytes.count(old.encode()) != 1 or bootstrap_bytes.count(new.encode()) != 1:
        return False
    if native_bytes.replace(old.encode(),new.encode(),1) == bootstrap_bytes:
        return True
    if kind != "elf":
        return False
    # GNU ld may reorder symbols when the build label changes. Ignore their
    # encoding order only after verifying every decoded entry and string.
    a, b = elf.File(native_bytes,2), elf.File(bootstrap_bytes,2)
    if a.sections != b.sections or old not in a.by_name or new not in b.by_name:
        return False
    if Counter(replace(s,name=new) if s.name == old else s for s in a.symbols) != Counter(b.symbols):
        return False
    strings = a.data(".strtab").replace(old.encode(),new.encode(),1)
    if Counter(strings.split(b"\0")) != Counter(b.data(".strtab").split(b"\0")):
        return False
    # Require literal equality everywhere else, including headers, padding,
    # section layout, loadable instructions, data and entry point.
    adjusted = bytearray(native_bytes)
    for name in (".strtab",".symtab"):
        sec = a.sections[name]
        adjusted[sec.offset:sec.offset+sec.size] = b.data(name)
    return adjusted == bootstrap_bytes


def compare(inputs, output, checkpoint=None):
    from w5.publish import locations
    from w5.support import parse
    with TemporaryDirectory(prefix="aura-compare-") as tmp:
        base = Path(tmp)
        candidate, baseline = base/"native", base/"bootstrap"
        native = build_native(inputs, candidate, checkpoint)
        bootstrap = build_bootstrap(inputs, baseline)
        report = {"mode":"compare","native":native,"bootstrap":bootstrap,"diagnostics":[]}
        # Scratch paths are private to this invocation.
        for side in (native, bootstrap):
            side.pop("elf", None)
        if native["status"] != "Accepted" or bootstrap["status"] != "Accepted":
            report["status"] = (native["status"] if native["status"] == bootstrap["status"] else "Unknown")
            report["diagnostics"] = [{"code":"ProducerVerdicts","stage":"compare",
                                      "detail":[native["status"],bootstrap["status"]]}]
            return report
        nm, bm = [parse(bounded(locations(p)[1])) for p in (candidate,baseline)]
        for name in ("project","revision","root","sourceHash"):
            if nm[name] != bm[name]:
                raise Fault("SnapshotMismatch",name,stage="compare")
        report.update({k:nm[k] for k in ("project","revision","root","sourceHash")})
        n, b = artifacts(candidate,nm), artifacts(baseline,bm)
        observations = [observed(side["elf"]) for side in (n,b)]
        report["observed"] = dict(zip(("native","bootstrap"),observations))
        results = {}
        for name in sorted(n.keys() | b.keys()):
            a, z = n.get(name), b.get(name)
            equal = a == z
            cause = "identical" if equal else "requires-review"
            if not equal and name in ("elf","start.o") and a and z:
                if build_symbol_only(a,z,nm["buildID"],bm["buildID"],name):
                    cause = "build-id-symbol-only"
            results[name] = {"native":sha(a) if a is not None else None,
                             "bootstrap":sha(z) if z is not None else None,"equal":equal,"classification":cause}
        report["artifacts"] = results
        if observations[0] != observations[1]:
            report.update(status="Rejected",diagnostics=[{"code":"BehaviorMismatch","stage":"execution"}])
        elif any(row["classification"] == "requires-review" for row in results.values()):
            report.update(status="Unknown",diagnostics=[{"code":"ArtifactDifference","stage":"compare"}])
        else:
            folder = locations(candidate)[0]
            # W5 publishes from a private workspace containing its validated image and witnesses.
            import os
            os.link(candidate, folder/"image")
            publish(output,folder,nm,True,())
            report.update(status="Accepted",elf=str(output),
                          **{k:nm[k] for k in ("buildID","validationID","artifactHash")})
        return report
