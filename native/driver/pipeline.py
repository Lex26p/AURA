"""Service the commands issued by the sealed Core0 compiler driver."""
from contextlib import ExitStack
from pathlib import Path
import resource
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from native.frontend.capture import select
from w5.publish import atomic
from w5.support import Fault, sha, wire
from w6.common import Snapshot, parse
from w7.runner import admission, limit

from .control import Controller
from .stages import Stages, normalize_error
from .toolchain import Toolchain, component_versions


def elapsed(start):
    return round((perf_counter_ns() - start) / 1_000_000, 3)


class Inputs:
    """Both producers use the same captured bytes / content-addressed reader."""

    def __init__(self, options, resources):
        self.options = options
        self.resources = resources
        self.selection = None

    def pin(self):
        if self.selection is None:
            a = self.options
            self.selection = self.resources.enter_context(
                select(a.source, project=a.project, revision=a.revision, store=a.store))
        return self.selection


class Services:
    def __init__(self, control, inputs, output, work, resources, cache):
        self.control, self.inputs, self.output = control, inputs, output
        self.work, self.resources, self.cache = work, resources, cache
        self.front = self.toolchain = self.manifest = None
        self.reused = False
        self.hashes = {}

    def pin(self):
        selected = self.inputs.pin()
        if selected.raw is not None:
            limit("sourceBytes", len(selected.raw))
            self.hashes["selection"] = sha(selected.raw)
        self.bridge = self.resources.enter_context(Stages(selected))

    def frontend(self):
        self.front = self.bridge.frontend()
        self.counts = admission(self.front.model()["packages"])
        self.hashes["frontend"] = sha(self.front.export_result())

    def semantic(self):
        self.sir = self.bridge.semantic(self.front)
        self.hashes["sir"] = self.sir.sir_hash

    def oir(self):
        self.components = component_versions()
        key = sha(wire([self.components, self.control.identity, self.front.project, self.front.revision,
                        self.front.root, self.hashes["frontend"], self.sir.sir_hash, "linux-x64/1"]))
        path = self.cache / (key[7:] + ".json") if self.cache else None
        if path and path.exists():
            entry = parse(Snapshot().read(path))
            if not self.control.can_reuse("oir", key, entry["key"]):
                raise Fault("CacheIdentity", "OIR input or producer differs", stage="oir")
            raw = wire(entry["artifact"])
            if sha(raw) != entry["digest"]:
                raise Fault("Integrity", "retained OIR digest", stage="oir")
            self.operational = self.bridge.reuse_oir(self.sir, raw)
            self.reused = True
        else:
            self.operational = self.bridge.oir(self.sir)
            if path:
                path.parent.mkdir(parents=True, exist_ok=True)
                raw = self.operational.export_result()
                atomic(path, wire({"key":key, "digest":sha(raw), "artifact":self.operational.model()}))
        self.hashes["oir"] = self.operational.oir_hash

    def mir(self):
        self.machine = self.bridge.mir(self.operational)
        self.hashes["mir"] = self.machine.mir_hash

    def backend(self):
        self.assembly = self.bridge.assembly(self.machine)
        self.hashes["assembly"] = sha(self.assembly.encode())

    def assemble(self):
        observed = {**self.bridge.versions, "driver":self.control.identity}
        if observed != self.components["images"]:
            raise Fault("ComponentIdentity", "loaded images differ from BuildInputs", stage="assemble")
        self.toolchain = Toolchain(self.work, self.front, self.sir, self.operational, self.machine,
                                   self.assembly, self.components, self.control)
        self.hashes["objects"] = self.toolchain.assemble()

    def link(self):
        self.hashes["linked"] = self.toolchain.link()

    def elf(self):
        manifest = self.toolchain.validate()
        self.hashes["elf"] = manifest["artifactHash"]
        limit("elfBytes", (self.work / "image").stat().st_size)

    def publish(self):
        self.manifest = self.toolchain.publish(self.output, self.control.statuses())


def build_native(inputs, output, checkpoint=None):
    started = perf_counter_ns()
    options = inputs.options
    times, diagnostics = {}, []
    with Controller(options.target, options.profile) as ctrl, ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix="aura-native-")))
        services = Services(ctrl, inputs, output, work, stack, options.cache)

        def record():
            front = services.front
            return {"status":ctrl.verdict, "mode":"native", "stages":ctrl.statuses(),
                    "lastAccepted":ctrl.last_accepted, "reused":ctrl.reused,
                    "project":front.project if front else options.project,
                    "revision":front.revision if front else options.revision,
                    "root":front.root if front else None, "hashes":dict(services.hashes),
                    "driverImage":ctrl.identity, "diagnostics":diagnostics,
                    "metrics":{"stageMs":times, "totalMs":elapsed(started),
                               "peakCompilerKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}}

        if ctrl.verdict == "Rejected":
            diagnostics.append({"stage":"pin","code":"UnsupportedProfile","target":options.target,"profile":options.profile})
        while (stage := ctrl.next()) is not None:
            if checkpoint:
                atomic(checkpoint, wire(record()))
            begin = perf_counter_ns()
            try:
                getattr(services, stage)()
            except Exception as exc:
                status, diagnostic = normalize_error(exc, stage, services.front or inputs.selection or options)
                diagnostics.append(diagnostic)
                ctrl.finish(stage, status)
            else:
                ctrl.finish(stage, "Accepted", reused=(stage == "oir" and services.reused))
            times[stage] = elapsed(begin)
        result = record()
        if services.toolchain is not None:
            result["metrics"]["externalToolMs"] = services.toolchain.tool_ms
        if services.manifest is not None:
            manifest = services.manifest
            result.update({k:manifest[k] for k in ("buildID","validationID","artifactHash")})
            result["metrics"]["elfBytes"] = output.stat().st_size
            result["elf"] = str(output)
        if checkpoint:
            atomic(checkpoint, wire(result))
        return result
