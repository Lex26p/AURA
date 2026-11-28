"""W5 platform services. All commands and driver verdicts arrive from the parent ELF."""
import struct
from tempfile import TemporaryFile
from time import perf_counter_ns

from native.driver import abi, toolchain as w5
from w5.support import Fault, bounded, check, parse, sha, wire
from w5.publish import atomic, locations
from w6.common import Snapshot
from w6.evidence import publish as publish_report

from .identity import validate_compiler


class Platform:
    def __init__(self, codec, work, source, output, cache, exe, diagnostics, clean, trace):
        self.codec = codec
        self.work, self.source, self.output, self.cache = work, source, output, cache
        self.exe, self.diagnostics, self.clean, self.trace = exe, diagnostics, clean, trace
        self.compiler = self.tools = self.manifest = self.cache_key = None
        self.facts = self.stage = self.state = None
        self.failure = None
        self.hit = False
        self.start = self.entered = perf_counter_ns()
        self.times = {}
        self.diagnostic_conflict = False
        if diagnostics:
            path = diagnostics.resolve()
            folder, sidecar = locations(output)
            protected = (source,output,exe,sidecar,locations(exe)[1])
            self.diagnostic_conflict = (path in {p.resolve() for p in protected}
                                        or path.is_relative_to(folder.resolve())
                                        or bool(cache and path.is_relative_to(cache.resolve())))

    def enter(self, stage_id):
        now = perf_counter_ns()
        if self.stage is not None:
            self.times[self.stage] = round((now-self.entered)/1e6,3)
        self.stage = abi.STAGES[stage_id-1] if 0 < stage_id <= len(abi.STAGES) else None
        self.entered = now

    def pin(self):
        check(not self.diagnostic_conflict,"OutputConflict","diagnostic path overlaps a compiler input or output")
        if self.diagnostics:
            # Test the report channel before opening the project. Preserve an
            # earlier release if the requested destination is already unusable.
            try:
                self.diagnostics.parent.mkdir(parents=True,exist_ok=True)
                if self.diagnostics.is_symlink() or (self.diagnostics.exists() and not self.diagnostics.is_file()):
                    raise OSError("expected a regular file")
                with TemporaryFile(dir=self.diagnostics.parent):
                    pass
            except OSError as exc:
                self.diagnostic_conflict = True
                raise Fault("OutputConflict","diagnostics: "+str(exc),stage="pin") from exc
        self.compiler = validate_compiler(self.exe)
        self.codec.pin()

    def cache_identity(self):
        front, sir = self.codec.front, self.codec.sir
        return sha(wire([self.compiler,front.project,front.revision,front.root,
                         sha(front.export_result()),sir.sir_hash,"linux-x64/1"]))

    def cache_probe(self):
        self.cache_key = self.cache_identity()
        record = self.cache / (self.cache_key[7:] + ".json")
        if self.clean or not record.exists():
            return (0,) * 17
        entry = parse(Snapshot().read(record))
        key = entry["key"]
        if not isinstance(key,str) or len(key) != 71 or not key.startswith("sha256:"):
            raise Fault("CacheIdentity","invalid cached key")
        raw = wire(entry["artifact"])
        check(sha(raw) == entry["digest"],"Integrity","saved OIR bytes")
        self.codec.cached_oir = raw
        return (1, *struct.unpack(">8I",bytes.fromhex(self.cache_key[7:])),
                *struct.unpack(">8I",bytes.fromhex(key[7:])))

    def cache_store(self):
        if self.cache is not None:
            key = self.cache_identity()
            self.cache.mkdir(parents=True,exist_ok=True)
            oir = self.codec.oir
            atomic(self.cache / (key[7:] + ".json"),wire({
                "key":key,"digest":sha(oir.export_result()),"artifact":oir.model()}))

    def hosted(self):
        front = self.codec.front
        entry = next(p["project"]["entry"] for p in front.model()["packages"]
                     if p["revisionID"] == front.revision)
        key = [front.project,entry["module"],entry["def"]]
        fn = next((f for f in self.codec.mir.model()["functions"] if f["id"] == key),None)
        sig = fn["signature"] if fn else {}
        external = fn and any(e["kind"] in ("Read","Write") and e.get("region") in sig["regions"]
                              for e in fn["effects"]["total"])
        self.facts = (int(fn is not None),len(sig.get("parameters",())),int(sig.get("result") == "U8"),int(bool(external)))
        return self.facts

    def hosted_entry(self, *facts):
        # W5 independently extracts the same facts. The caller has just received
        # dHosted's success in the compiler process before requesting assembly.
        check(tuple(facts) == self.facts,"SnapshotMismatch","hosted entry facts")

    def assemble(self):
        codec = self.codec
        check(self.facts is not None,"MissingEvidence","Core0 hosted entry gate")
        # The adapter serves one compiler, one build, in a private process.
        w5.PRODUCER = "AURA.Stage1/W8.9"
        self.tools = w5.Toolchain(self.work,codec.front,codec.sir,codec.oir,codec.mir,codec.assembly,
                                  {"stage1":self.compiler},self)
        self.tools.assemble()

    def statuses(self):
        return self.state

    def statuses_from_wire(self, states):
        check(len(states) == len(abi.STAGES) and all(s < len(abi.STATES) for s in states),
              "InvalidEvidence","driver status vector")
        return {name:abi.STATES[s] for name,s in zip(abi.STAGES,states,strict=True)}

    def publish(self, states):
        self.state = self.statuses_from_wire(states)
        self.manifest = self.tools.publish(self.output,self.state)

    def result(self, verdict, last, *states):
        self.enter(0)
        status = abi.STATES[verdict]
        stages = self.statuses_from_wire(states)
        check(status in ("Accepted","Rejected","Unknown"),"InvalidEvidence","terminal driver verdict")
        front = self.codec.front
        row = {"status":status,"mode":"stage1","stages":stages,
               "lastAccepted":abi.STAGES[last-1] if last else None,
               "diagnostics":[self.failure] if self.failure else [],"compiler":self.compiler,
               "project":front.project if front else self.codec.project,
               "revision":front.revision if front else self.codec.revision,"root":front.root if front else None,
               "reused":["oir"] if self.hit and stages["oir"] == "Accepted" else [],
               "metrics":{"stageMs":self.times,"adapterMs":round((perf_counter_ns()-self.start)/1e6,3)},
               "adapterAudit":self.trace}
        if status == "Accepted":
            check(self.manifest is not None and all(s == "Accepted" for s in stages.values()),
                  "InvalidEvidence","positive driver verdict without published evidence")
            row.update({k:self.manifest[k] for k in ("buildID","artifactHash","validationID")})
            row["elf"] = str(self.output)
        elif self.failure is None:
            row["diagnostics"] = [{"stage":next((k for k,v in stages.items() if v == status),"driver"),
                                   "code":"MissingEvidence","detail":"native stage terminated without details"}]
        delivered = False
        if self.diagnostics and not self.diagnostic_conflict:
            try:
                publish_report(self.diagnostics,row)
                delivered = True
            except OSError as exc:
                # The release verdict has already been emitted by the AURA
                # driver. Report delivery errors alongside that verdict.
                row["diagnosticWriteError"] = {"code":"BuildIO","detail":str(exc)}
        if status != "Accepted" and not delivered:
            folder = self.output.with_name(self.output.name + ".failures")
            try:
                check(not folder.is_symlink(),"OutputConflict","redirected failure directory")
                path = folder / (sha(wire(row))[7:] + ".json")
                publish_report(path,row)
                row["diagnosticFile"] = str(path)
            except (Fault,OSError) as exc:
                row["diagnosticWriteError"] = {"code":"BuildIO","detail":str(exc)}
        atomic(self.work/"result.json",wire(row))
