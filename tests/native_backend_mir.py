"""W8.7 MIR selection and detached verification on the published W4 OIR controls."""
from contextlib import ExitStack
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.backend.api import Backend
from w1.wire import cj1
from w3.wire import OperationalResult
from w4 import api as reference
from w4.wire import mir_hash


def source(path):
    raw=path.read_bytes()
    data=json.loads(raw)
    return OperationalResult(data["revision"],data["root"],data["sirHash"],data["oirHash"],raw)


def cases():
    for name in ("arithmetic","arguments","pressure","records","indexed","swap","enum","notify"):
        yield name,source(ROOT/"w4/examples/oir"/(name+".oir"))
    from w2.tests import programs as c
    from native.frontend.api import load
    from native.semantic.api import compile_result
    from w3.api import build
    with TemporaryDirectory(prefix="aura-w87-numeric-") as work:
        for width,limit in (("u8",255),("u32",4294967295)):
            ops=[c.n("add",width+".add.checked",{width:limit},{width:1}),
                 c.n("sub",width+".sub.checked",{width:0},{width:1}),
                 c.n("mul",width+".mul.checked",{width:limit},{width:2})]
            for relation in ("eq","ne","lt","le","gt","ge"):
                ops.append(c.n(relation,width+"."+relation,{width:limit},{width:0}))
            if width=="u8":
                ops.append(c.n("widen","u8.widen",{"u8":255}))
            else:
                ops.append(c.n("convert","u32.convert.exact",{"u32":256}))
            model=c.one("machine"+width,[c.linear("run",[],"U8",ops,c.ret({"u8":1}))])
            path=Path(work)/(width+".cj1")
            path.write_bytes(cj1.encode(model))
            yield width+"-boundaries",build(compile_result(load(path,mode="native"),mode="native"))


def alterations(mir):
    def change(name,edit):
        candidate=deepcopy(mir)
        edit(candidate)
        candidate["mirHash"]=mir_hash(candidate)
        return name,candidate
    def first(value):
        return value["functions"][0]["blocks"][0]["instructions"][0]
    yield change("revision",lambda m:m.update(revision="sha256:"+"0"*64))
    yield change("machine-op",lambda m:first(m).update(opID="X64.000"))
    yield change("origin",lambda m:first(m)["origin"].update(sourceNode="foreign"))
    yield change("operand-width",lambda m:first(m)["operandTypes"][0].update(bits=16))
    yield change("clobbered",lambda m:first(m).update(writes=[]))
    yield change("frame",lambda m:m["functions"][0]["plan"].update(frameBytes=3))
    yield change("abi",lambda m:m["functions"][0]["plan"]["abi"].update(result="unit"))
    yield change("transition",lambda m:m["functions"][0]["blocks"][0].update(successors=[]))
    yield change("dependency",lambda m:m["functions"][0].update(dependencyMap={}))
    yield change("stack-path",lambda m:m["functions"][0].update(stackPathBytes=0))
    yield change("extra-field",lambda m:first(m).update(extra=True))
    yield "digest",dict(mir,mirHash="sha256:"+"0"*64)


def run(component):
    results={}
    mutations={}
    with Backend(implementation_dir=component) as backend:
        for name,hand in cases():
            truth=reference.build(hand)
            with ExitStack() as disabled:
                for target in ("w4.api.build","w4.api.allocate","w4.layout.allocate","w4.select_x64.select_function",
                               "w4.api.check_mir","w4.model.machine_function",
                               "w4.isa.describe"):
                    disabled.enter_context(patch(target,side_effect=AssertionError(target)))
                result=backend.mir(hand)
                payload=result.export_result()
                assert payload==truth.export_result(),(name,result.mir_hash,truth.mir_hash)
                results[name]={"status":"Accepted","revision":hand.revision,"oirHash":hand.oir_hash,
                               "mirHash":result.mir_hash,"bytes":len(payload),"sha256":hashlib.sha256(payload).hexdigest()}
                if name=="arguments":
                    artifact=result.model()
                    assert backend.validate("mir",hand,payload)["status"]=="Accepted"
                    for label,candidate in alterations(artifact):
                        report=backend.validate("mir",hand,cj1.wire(candidate))
                        assert report["status"]=="Rejected",(label,report)
                        mutations[label]=report["diagnostic"]["code"]
        return {"status":"Accepted","component":backend.stats.get("image"),"selection":results,"mutations":mutations}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    opts=parser.parse_args()
    data=run(opts.component)
    opts.output.parent.mkdir(exist_ok=True,parents=True)
    opts.output.write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")
    print("MIR controls",len(data["selection"]),"negative controls",len(data["mutations"]),data["status"])
