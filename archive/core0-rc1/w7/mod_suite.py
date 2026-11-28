"""Execute Mod/1 examples and reject broken routes against the public store admission."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile

from w1.wire import Failure, cj1
from w7.mod_inputs import chain, mutated, seal
from w7.store import Store

HERE = Path(__file__).resolve().parent
ART = HERE/"artifacts"/"mod"
EXPECTED = {"exitCode":71,"stdoutHex":"4700","stderrHex":"","packetsHex":["4700"]}


def main():
    from w7.runner import validate
    rows = []
    with tempfile.TemporaryDirectory(prefix="aura-w7-mod-") as tmp:
        for name, count, ext in (("two",2,False),("nested",3,False),("external",3,True)):
            folder = ART/name
            folder.mkdir(parents=True,exist_ok=True)
            lib, p = chain(count,external=ext)
            with Store(Path(tmp)/(name+".sqlite")) as db:
                if lib is not None:
                    db.publish(lib,expected=None,request_id="install-provider")
                    (folder/"provider.cj1").write_bytes(cj1.encode(lib))
                pin = db.publish(p,expected=None,request_id="install-app")
                src = db.export(pin,Path(tmp)/(name+"-source"))
                (folder/"source.cj1").write_bytes(src.read_bytes())
                if ext:
                    # Install a different provider version under its own HEAD before compiling.
                    lib_pin = db.pin(lib["project"]["id"])
                    row = db.read(lib_pin,"leaf","secret",part="block",block="entry")
                    db.patch_node(lib_pin,"leaf","secret","entry","done",{"id":"done","op":"return","version":1,"args":[{"u8":99}]},
                                  expected_module_hash=row["moduleHash"],request_id="lib-v2")
                m = db.build(pin,folder/"program",keep_intermediates=True)
            report = validate(folder/"source.cj1",folder/"program",expected=EXPECTED)
            if report["status"] != "Accepted":
                raise AssertionError((name,report["diagnostics"]))
            sir = json.loads((folder/"program.build"/"module.sir").read_bytes())
            edges = sir["importGraph"]["edges"]
            assert len(edges) == count-1
            calls = [{"from":f["id"],"to":n["callee"]} for f in sir["functions"] for b in f["blocks"]
                     for n in b["operations"] if n["op"] == "call"]
            assert any(c["from"][-1]=="read" and c["to"][-1]=="secret" for c in calls)
            rows.append({"case":name,"revision":pin.revision,"artifactHash":m["artifactHash"],"units":m["units"],
                         "importEdges":edges,"resolvedCalls":calls,"observed":report["observed"],
                         "stages":report["stages"],"packages":[[proj["input"]["id"],proj["revision"]] for proj in sir["projects"]]})
        negative = {"without-import":"MissingImport","transitive-only":"MissingImport","private-export":"PrivateAccess",
                    "stale-defid":"MissingTarget","closed-slot":"ClosedExport","arg-signature":"InvalidReference","argument-type":"TypeMismatch",
                    "public-contract":"ContractMismatch","cycle":"ModuleCycle","wrong-kind":"InvalidReference"}
        with Store(Path(tmp)/"reject.sqlite") as db:
            for case, expected in negative.items():
                try:
                    db.publish(mutated(case),expected=None,request_id=case)
                except Failure as exc:
                    assert exc.item["code"] == expected, (case,exc.item)
                    rows.append({"case":case,"status":"Rejected","diagnostic":exc.item})
                else:
                    raise AssertionError(case)
            assert db.db.execute("SELECT COUNT(*) FROM heads").fetchone()[0] == 0
            lib, p = chain(3,external=True)
            db.publish(lib,expected=None,request_id="lib")
            broken = deepcopy(p)
            broken["snapshot"]["locks"][0]["revision"] = "sha256:"+"1"*64
            try:
                db.publish(seal(broken),expected=None,request_id="missing-pinned-provider")
            except Failure as exc:
                assert exc.item["code"] == "MissingObject",exc.item
                rows.append({"case":"missing-pinned-provider","status":"Rejected","diagnostic":exc.item})
            else:
                raise AssertionError("missing-pinned-provider")
    results = HERE/"results"
    results.mkdir(exist_ok=True)
    (results/"mod.json").write_text(json.dumps({"status":"Accepted","cases":rows},ensure_ascii=False,indent=2)+"\n")
    print("Mod/1:",len(rows),"cases",flush=True)


if __name__ == "__main__":
    main()
