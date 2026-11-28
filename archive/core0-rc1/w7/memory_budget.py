"""Finite old/new storage-budget witness. No large prior-model allocation is attempted."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import types
from w1.frontend import load
from w1.wire import cj1
from w2.semantic import compile_result
from w3.api import build as oir_build
from w4.api import build as mir_build
from w7 import oracle
from w6.oracle import OutsideProfile

HERE=Path(__file__).resolve().parent
OLD="sha256:40f6f5c6a47d7f58e82bee592c48e9f28064799876923e02fbed27f0ad56f0fe"
def sha(data):return "sha256:"+hashlib.sha256(data).hexdigest()

def main():
    from w2.tests import programs as c
    from w5.tests.programs import u8
    # Recover the exact first W7 oracle in memory for a small, safe control.
    # Compare the fingerprint to the earlier stored admission in this receipt.
    now=(HERE/"oracle.py").read_bytes()
    before=now.decode().replace("self.frames=[];self.storage_budget=budget","self.frames=[];self.invocations=[]")
    old_guard="""        # Count logical elements, including zero-byte Unit, over all dimensions
        # and all dynamic stack allocations in this same observation.
        self.storage_budget-=1
        need(self.storage_budget>=0,"oracle aggregate budget")
"""
    assert before.count(old_guard)==1
    before=before.replace(old_guard,"").replace('need(typ["array"]<=self.storage_budget', 'need(typ["array"]<=self.remaining')
    old_hash=sha(before.encode())
    # This literal pins the archived preliminary candidate recovered by the test.
    assert old_hash==OLD
    module=types.ModuleType("w7._old_storage_witness");sys.modules[module.__name__]=module
    exec(compile(before,"<sealed-preliminary-W7-oracle>","exec"),module.__dict__)
    small={"array":64,"element":{"array":64,"element":"Unit"}}
    v=module.World({}, {}, [],65).blank(small)
    materialized=1+len(v.item)+sum(len(t.item) for t in v.item)
    assert materialized==4161
    try:oracle.World({}, {}, [],65).blank(small)
    except OutsideProfile as exc:assert str(exc)=="oracle aggregate budget"
    else:raise AssertionError("corrected oracle exceeded storage budget")
    # The previous version is never invoked for this large logical value.
    typ="Unit"
    for _ in range(3):typ={"array":4096,"element":typ}
    program=c.one("w7logicalBudget",[c.linear("run",[],"U8",[c.n("large","stack.place",typ)],c.ret(u8(0)))])
    source=HERE/"corpus/limits/large-zero-byte-aggregate.cj1"
    source.parent.mkdir(parents=True,exist_ok=True);source.write_bytes(cj1.encode(program))
    with tempfile.TemporaryDirectory() as tmp:
        local=Path(tmp)/"source";local.write_bytes(source.read_bytes());s=compile_result(load(local,revision=program["revisionID"]));o=oir_build(s);m=mir_build(o)
        try:oracle.observe_layers([program],s.model(),o.model(),program["revisionID"],budget=50000)
        except OutsideProfile as e:reason=str(e);assert reason=="oracle aggregate budget"
        else:raise AssertionError("unbounded logical extent")
    from w7.runner import qualify
    target=HERE/"artifacts/corpus/limits/large-stop/program"
    target.parent.mkdir(parents=True,exist_ok=True)
    public=qualify(source,target)
    assert public["status"]=="Unknown" and public["diagnostics"][0]["detail"]==reason,public
    assert public["w6"]["status"]=="Accepted" and "execution" not in public["stages"]
    report={"status":"Accepted","publicVerdict":public["status"],"validationID":public["validationID"],
            "publicEvidence":str(Path(str(target)+".w7.json").relative_to(HERE)),"normativeType":"[4096][4096][4096]Unit","leafCount":4096**3,
            "machinePayloadBytes":0,"revision":program["revisionID"],"sirHash":s.sir_hash,"oirHash":o.oir_hash,"mirHash":m.mir_hash,
            "smallControl":{"dimensions":[64,64],"budget":65,"previousNodesAllocated":materialized,"previousOracle":old_hash,
                "previousFreezeID":"sha256:b8cfb41ec925252234352816fe09c1fcea603c33ae960f6f437aae3b6756bd3d",
                "currentStatus":"Unknown","currentReason":"oracle aggregate budget"},
            "large":{"budget":50000,"currentStatus":"Unknown","reason":reason,"previousExecuted":False},
            "currentOracle":sha(now)}
    dest=HERE/"results/corpus-storage-budget.json"
    dest.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n",encoding="utf8")
    print(json.dumps(report))

if __name__=="__main__":main()

