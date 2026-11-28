"""Private wire, hash, storage and GNU tool service for either W8.10 generation."""
from functools import partial
from pathlib import Path
import sys
from time import perf_counter_ns

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))

from native.driver import abi, toolchain
from native.driver.stages import normalize_error
from native.stage1 import w5_port
from native.stage1.adapter import dispatch
from native.stage1.guard import install
from native.stage2.codec import Codec, layout
from native.stage2.identity import validate_compiler
from w5.publish import atomic
from w5.support import Fault, check, sha, wire
from w6.evidence import publish as publish_report


class Toolchain(toolchain.Toolchain):
    # The frozen W5 implementation assigns the legacy frontend name in its
    # input manifest. Record the current native version before W5 hashes it.
    @property
    def inputs(self):
        return self._inputs

    @inputs.setter
    def inputs(self, facts):
        self._inputs={**facts,"frontend":"AURA.NativeFrontend/W8.10"}


class Platform(w5_port.Platform):
    def __init__(self, *args, generation):
        super().__init__(*args)
        self.generation=generation
        self.mode=f"stage{generation}"

    def assemble(self):
        check(self.facts is not None,"MissingEvidence","Core0 hosted entry gate")
        c=self.codec
        toolchain.PRODUCER=f"AURA.Stage{self.generation}/W8.10"
        self.tools=Toolchain(self.work,c.front,c.sir,c.oir,c.mir,c.assembly,{self.mode:self.compiler},self)
        self.tools.assemble()

    def result(self, verdict, last, *states):
        self.enter(0)
        status=abi.STATES[verdict]
        stages=self.statuses_from_wire(states)
        check(status in ("Accepted","Rejected","Unknown"),"InvalidEvidence","terminal native driver verdict")
        front=self.codec.front
        row={"status":status,"mode":self.mode,"stages":stages,"compiler":self.compiler,
             "lastAccepted":abi.STAGES[last-1] if last else None,
             "project":front.project if front else self.codec.project,
             "revision":front.revision if front else self.codec.revision,"root":front.root if front else None,
             "diagnostics":[self.failure] if self.failure else [],
             "reused":["oir"] if self.hit and stages["oir"]=="Accepted" else [],
             "metrics":{"stageMs":self.times,"adapterMs":round((perf_counter_ns()-self.start)/1e6,3)},
             "adapterAudit":self.trace}
        if status=="Accepted":
            check(self.manifest is not None and all(s=="Accepted" for s in stages.values()),
                  "InvalidEvidence","positive driver verdict without published evidence")
            row.update({k:self.manifest[k] for k in ("buildID","artifactHash","validationID")})
            row["elf"]=str(self.output)
        elif not self.failure:
            row["diagnostics"]=[{"code":"MissingEvidence","stage":self.stage or "driver"}]
        delivered=False
        if self.diagnostics and not self.diagnostic_conflict:
            try:
                publish_report(self.diagnostics,row)
                delivered=True
            except OSError as exc:
                row["diagnosticWriteError"]={"code":"BuildIO","detail":str(exc)}
        if status!="Accepted" and not delivered:
            folder=self.output.with_name(self.output.name+".failures")
            try:
                check(not folder.is_symlink(),"OutputConflict","redirected failure directory")
                path=folder/(sha(wire(row))[7:]+".json")
                publish_report(path,row)
                row["diagnosticFile"]=str(path)
            except (Fault,OSError) as exc:
                row["diagnosticWriteError"]={"code":"BuildIO","detail":str(exc)}
        atomic(self.work/"result.json",wire(row))


def serve(argv):
    work,source,output,cache,exe,project,revision,store,diagnostics,clean,generation=argv
    work,source,output,exe=map(Path,(work,source,output,exe))
    generation=int(generation)
    check(generation in (1,2),"InvalidConfiguration","native host generation")
    cache=Path(cache) if cache else None
    trace=install()
    # One private service per compiler process. Keep the inherited preflight
    # for diagnostic destinations and replace its release identity verifier.
    w5_port.validate_compiler=partial(validate_compiler,generation=generation)
    with layout(work) as profile:
        codec=Codec(work,source,output,cache,exe,project or None,revision or None,Path(store) if store else None,
                    profile=profile)
        try:
            port=Platform(codec,work,source,output,cache,exe,Path(diagnostics) if diagnostics else None,
                          clean=="1",trace,generation=generation)
            while line:=sys.stdin.buffer.readline(1025):
                if len(line)>1024 or not line.endswith(b"\n"):
                    return 2
                name,*values=line.decode("ascii").split()
                try:
                    args=[int(word) for word in values]
                    check(all(0<=n<=0xffffffff for n in args),"InvalidEvidence","platform request outside U32")
                    reply=dispatch(port,name,args)
                    check(all(type(n) is int and 0<=n<=0xffffffff for n in reply),"InvalidEvidence","platform reply")
                    print("OK",*reply,flush=True)
                except Exception as exc:
                    status,port.failure=normalize_error(exc,port.stage or "pin",codec.front or codec)
                    print("ERR",3 if status=="Rejected" else 4,flush=True)
        finally:
            codec.close()
    return 0


if __name__=="__main__":
    raise SystemExit(serve(sys.argv[1:]))
