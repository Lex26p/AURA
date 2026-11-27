"""Move a real published HEAD after pinning and exercise a zero-initialized static object."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w1.testdata import publish
from w2.tests import programs as c
from w5 import driver, elf
from w5.publish import locations
from w5.support import Fault, bounded, parse, sha
from w5.verification import verify_build


def run():
    constant={"id":"zero","name":"zero","kind":"static","visibility":"private","type":"U32","initial":{"u32":0}}
    ops=[c.n("address","static.place",{"module":"app","def":"zero"}),
         c.n("value","ref.load",c.v("address")),c.n("isz","u32.eq",c.v("value"),{"u32":0})]
    blocks=[c.block("entry",ops,c.n("choose","condbr",c.v("isz"),c.edge("ok"),c.edge("bad"))),
            c.block("ok",[],c.ret({"u8":71},"yes")),c.block("bad",[],c.ret({"u8":19},"no"))]
    original=c.one("zerostatic",[constant,c.fn("run",[],"U8",blocks)])
    changed=parse(bounded(ROOT/"w5/examples/A-hello.cj1"))
    with tempfile.TemporaryDirectory(prefix="w5-snapshot-") as name:
        base=Path(name); store=base/"store"
        publish(store,original)
        stages=driver.stages
        def update_head(front):
            assert front.revision==original["revisionID"]
            publish(store,changed,generation=2)
            return stages(front)
        out=base/"retained"
        with patch("w5.driver.stages",side_effect=update_head):
            m=driver.build(store,out,emit=["asm","object","mir","oir","sir"])
        assert m["revision"]!=parse(bounded(store/"HEAD"))["revision"]
        folder,manifest=locations(out)
        proof=verify_build(manifest)
        assert proof["buildID"]==m["buildID"]
        raw=bounded(out)
        view=elf.inspect_image(raw)
        data=view["sections"][".rodata"]
        assert raw[data["offset"]:data["offset"]+data["size"]]==bytes(4)
        assert any(x["symbol"].startswith("aura_d_") for x in m["link"]["relocations"])
        native=subprocess.run([out],env={},capture_output=True,timeout=5)
        assert (native.returncode,native.stdout,native.stderr)==(71,b"",b"")
        bad=base/"wrong.cj1"; bad.write_bytes(b"[]")
        try:
            driver.build(bad,base/"should-not-exist")
        except Fault as err:
            assert err.code=="InvalidManifest"
        else:
            raise AssertionError("invalid root admitted")
        assert not (base/"should-not-exist").exists()
        return {"status":"Accepted","selectedRevision":m["revision"],"newHEAD":changed["revisionID"],"buildID":m["buildID"],
                "elfHash":sha(raw),"zeroConstant":{"bytes":"00000000","nativeExit":71},
                "invalidRoot":"InvalidManifest","retained":sorted(p.name for p in folder.iterdir())}


if __name__=="__main__":
    result=run()
    (ROOT/"w5/tests/snapshot-results.json").write_text(json.dumps(result,indent=2)+"\n")
    print(result["status"],result["buildID"])
