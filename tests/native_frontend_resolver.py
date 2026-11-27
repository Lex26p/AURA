"""Compare native Mod/1 identity, layout and pinned interface resolution with W1."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from native.frontend import api
from w1 import frontend, testdata
from w1.wire import Failure, cj1
from w7.mod_inputs import mutated


def cases(work):
    sample = testdata.sample()
    yield "public-nominal-layouts", ROOT / "w1/example.cj1", sample["revisionID"], None

    provider, consumer = testdata.external()
    objects = work / "objects-for-closure"
    testdata.publish(objects, provider)
    testdata.publish(objects, consumer)
    yield "locked-foreign-record-and-function", objects, consumer["revisionID"], None

    # A real import for this dependency still names the original export slot.
    bad_slot = deepcopy(consumer)
    bad_slot["snapshot"]["locks"][0]["slot"] = "elsewhere"
    testdata.reseal_snapshot(bad_slot)
    testdata.publish(objects, bad_slot)
    yield "lock-slot-disagrees-with-import", objects, bad_slot["revisionID"], "ContractMismatch"

    # Unused locks are checked as well. Otherwise a stale view's digest could
    # slip through an implementation that only visits the live import graph.
    bad_digest = deepcopy(consumer)
    lock = dict(bad_digest["snapshot"]["locks"][0], dependency="unused",
                interface="sha256:" + "0" * 64)
    bad_digest["snapshot"]["locks"].append(lock)
    testdata.reseal_snapshot(bad_digest)
    testdata.publish(objects, bad_digest)
    yield "unused-lock-still-verifies-interface", objects, bad_digest["revisionID"], "ContractMismatch"

    # Historical W1 N39. The returned type is a valid declaration in geometry,
    # but projecting it from consumer must enforce the caller's visibility.
    geo, _, client = sample["modules"]
    fn = next(d for d in geo["definitions"] if d["id"] == "value")
    fn["body"]["contract"]["result"] = {"nominal":{"module":"geometry","def":"unrelated"}}
    client["definitions"][0]["body"]["blocks"][0]["operations"].append({
        "id":"projection","op":"record.field","version":1,"args":[{"node":"invoke","slot":0},"different"]})
    interface = cj1.digest("interface",cj1.public_view(geo,"api","survey"))
    for imp in client["imports"]:
        imp["interface"] = interface
    private = testdata.seal(sample)
    path = work / "private.cj1"
    path.write_bytes(cj1.encode(private))
    yield "private-transitive-record-projection", path, private["revisionID"], "PrivateAccess"

    model = json.loads((ROOT/"w1/example.cj1").read_bytes())
    model["snapshot"]["identities"].reverse()
    path = work / "ordering.cj1"
    path.write_bytes(cj1.wire(model))
    yield "noncanonical-identity-registry", path, model["revisionID"], "InvalidCJ1"

    for name, mutation, code in [("cycle-with-blocked-client","cycle","ModuleCycle"),
                                 ("private-export-target","private-export","PrivateAccess")]:
        model = mutated(mutation)
        path = work / (mutation + ".cj1")
        path.write_bytes(cj1.encode(model))
        yield name, path, model["revisionID"], code


def observe(operation):
    try:
        result = operation()
        return {"status":"Accepted", "w2SHA256":cj1.sha(result.export_result()),
                "modules":result.model()["resolvedModules"]}, result.export_result()
    except Failure as fault:
        return {"status":"Rejected", "diagnostic":fault.item}, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-only",action="store_true")
    parser.add_argument("--output",type=Path)
    args = parser.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix="aura-w85-resolution-") as tmp:
        for name, path, revision, expected in cases(Path(tmp)):
            reference, ref_bytes = observe(lambda: frontend.load(path,revision=revision))
            row = {"case":name, "revision":revision, "expectedCode":expected,"bootstrap":reference}
            ok = reference.get("diagnostic",{}).get("code") == expected
            if not args.oracle_only:
                with (patch.object(api,"reference",side_effect=AssertionError("Bootstrap used by native")),
                      patch.object(frontend,"resolve",side_effect=AssertionError("Python resolver invoked"))):
                    native, actual = observe(lambda: api.load(path,mode="native",revision=revision))
                row["native"] = native
                ok = (ok and native["status"] == reference["status"]
                      and native.get("diagnostic",{}).get("code") == expected and ref_bytes == actual)
                if name == "private-transitive-record-projection":
                    loc = native.get("diagnostic",{})
                    ok = ok and (loc.get("module"),loc.get("definition"),loc.get("node")) == (
                        "consumer","run","projection")
                if name == "cycle-with-blocked-client":
                    loc = native.get("diagnostic",{})
                    ok = ok and loc.get("module") == reference["diagnostic"]["module"] == "middle"
                if name == "private-export-target":
                    loc = native.get("diagnostic",{})
                    ok = (ok and (loc.get("module"),loc.get("definition")) == ("leaf","secret")
                          and loc.get("field","").endswith("/exports/0/target"))
            row["status"] = "Accepted" if ok else "Rejected"
            rows.append(row)
    output = {"scope":"W1 oracle" if args.oracle_only else "W8.5 native resolver with W1 oracle",
              "cases":rows,"status":"Accepted" if all(row["status"]=="Accepted" for row in rows) else "Rejected"}
    data = json.dumps(output,ensure_ascii=False,indent=2) + "\n"
    if args.output:
        args.output.write_text(data,encoding="utf-8")
    print(output["status"], [(r["case"],r["status"]) for r in rows],flush=True)
    return output["status"] != "Accepted"


if __name__ == "__main__":
    sys.exit(main())
