"""Compare native W4 allocation with the registered W4 examples and corrupt physical plans."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.backend.api import Backend
from native.semantic.abi import BUDGET
from w1.wire import cj1
from w3.wire import oir_hash
from w4.layout import allocate
from w4.model import static_images


def difference(a,b,at=""):
    if type(a) is not type(b):
        return at,a,b
    if isinstance(a,dict):
        if a.keys()!=b.keys():
            return at, sorted(a),sorted(b)
        for k in a:
            found=difference(a[k],b[k],at+"/"+k)
            if found: return found
    elif isinstance(a,list):
        if len(a)!=len(b): return at,len(a),len(b)
        for i,(x,y) in enumerate(zip(a,b)):
            found=difference(x,y,at+"/"+str(i))
            if found: return found
    elif a!=b:
        return at,a,b
    return None


def static_source():
    from w1.frontend import load
    from w2.semantic import compile_result
    from w2.tests import programs as c
    from w3.api import build
    item=c.record("item",[c.param("tag","U8"),c.param("number","U32")])
    ref={"module":"app","def":"item"}
    rec={"record":ref,"fields":[c.field("tag",{"u8":211}),c.field("number",{"u32":0xFE32489A})]}
    values=[
        ("rows",{"array":2,"element":{"nominal":ref}},{"array":[rec,rec]}),
        ("compact",{"result":"U8.Overflow"},{"form":"U8.Overflow","err":"Overflow"}),
        ("large",{"result":"U32.Underflow"},{"form":"U32.Underflow","ok":{"u32":0x87261045}}),
    ]
    ds=[{"id":k,"name":k,"kind":"static","visibility":"private","type":t,"initial":v} for k,t,v in values]
    src=c.one("backendData",[item,*ds,c.linear("run",[],"U8",[],c.ret({"u8":0}))])
    with TemporaryDirectory(prefix="aura-static-") as folder:
        path=Path(folder)/"input.cj1"
        path.write_bytes(cj1.encode(src))
        return build(compile_result(load(path,revision=src["revisionID"]))).model()


def run(directory=None):
    output={"functions":[],"mutations":[],"staticImages":[]}
    with Backend(implementation_dir=directory) as backend:
        output["image"]=backend.stats["image"]
        output["allocationBudget"]=backend.arena.mem[BUDGET]
        for case in ("arguments","pressure","swap","records","indexed","arithmetic","enum"):
            raw=(ROOT/"w4/examples/oir"/(case+".oir")).read_bytes()
            oir=json.loads(raw)
            assert oir["oirHash"]==oir_hash(oir),case
            backend.reset()
            root=backend.arena.store(oir)
            statics=backend.arena.read(backend.call("bpStatics",root))
            assert statics==static_images(oir),(case,statics,static_images(oir))
            if statics:
                output["staticImages"].append({"case":case,"statics":statics})
            for fn in oir["functions"]:
                oracle=allocate(fn,oir)
                backend.reset()
                root=backend.arena.store(oir)
                function=backend.arena.store(fn)
                with patch("w4.layout.allocate",side_effect=AssertionError("native W4 fallback")):
                    actual=backend.arena.read(backend.call("bpPlan",root,function))
                    result=difference(oracle,actual)
                    if result is not None:
                        raise AssertionError((case,fn["id"],result))
                    assert backend.call("bpValidatePlan",root,function,backend.arena.store(actual))==1
                spills=sum(s["kind"]=="spill" for s in actual["slots"].values())
                rep={"case":case,"function":fn["id"],"sha256":hashlib.sha256(cj1.wire(actual)).hexdigest(),
                     "byteEqual":True,"frameBytes":actual["frameBytes"],"spills":spills}
                output["functions"].append(rep)
                if case=="pressure" and spills:
                    assert actual["abi"]["result"]=="hidden" and actual["acrossCalls"]
                    live=actual["interference"]
                    homes=actual["values"]
                    pair=next((a,b) for a,others in live.items() for b in others
                              if homes[a]["kind"]==homes[b]["kind"]=="reg")
                    bad=deepcopy(actual)
                    bad["values"][pair[0]]["reg"]=homes[pair[1]]["reg"]
                    changes=[("interfering-registers",bad)]
                    bad=deepcopy(actual)
                    bad["frameBytes"]-=1
                    changes.append(("misaligned-frame",bad))
                    bad=deepcopy(actual)
                    bad["abi"]["arguments"][0]["reg"]="rdi"
                    changes.append(("hidden-result-argument-shift",bad))
                    bad=deepcopy(actual)
                    bad["valueInfo"][pair[0]]["ranges"]=[]
                    changes.append(("lost-live-range",bad))
                    bad=deepcopy(actual)
                    first,second=list(bad["saved"])[:2]
                    bad["saved"][first]=bad["saved"][second]
                    changes.append(("aliased-callee-save",bad))
                    bad=deepcopy(actual)
                    bad["outgoingBytes"]=0
                    if actual["outgoingBytes"]:
                        changes.append(("omitted-stack-arguments",bad))
                    for name,changed in changes:
                        backend.reset()
                        assert backend.call("bpValidatePlan",backend.arena.store(oir),backend.arena.store(fn),
                                            backend.arena.store(changed))==0,name
                        output["mutations"].append(name)
        assert len(output["mutations"])>=5
        model=static_source()
        backend.reset()
        data=backend.arena.read(backend.call("bpStatics",backend.arena.store(model)))
        assert data==static_images(model) and len(data)==3,(data,static_images(model))
        output["staticImages"].append({"case":"padded-record-array-and-result-codecs","statics":data})
    return {**output,"status":"Accepted"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--component",type=Path)
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args()
    result=run(args.component)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2)+"\n",encoding="utf8")
    print("Accepted",len(result["functions"]),"plans,",len(result["mutations"]),"rejected mutations")
