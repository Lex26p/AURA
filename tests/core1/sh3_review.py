"""Independent SH3 consumer and publication review, using the public build and Verify commands."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from sh2_review import SOURCE, canonical, digest, published_state, run_archived_input
from sh3_golden import PIN, ROOT
from sh3_harness import cli, events

PINS = ROOT/"evidence/self-hosting/sh3-products.json"


def saturated_namespace(component):
    """Distinguish all 4096 names by their last four bytes at the indexer's declared capacity."""
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    from sh3_admission import admitted_component
    from sh3_wire import exchange
    rows = [{"kind":"type","key":"A"*44+f"{i:04d}","phase":"ok"} for i in range(4096)]
    with admitted_component(component) as (fd,_):
        reply = exchange(fd,"Stress",{"types":[],"functions":[]},rows)
    assert reply["status"] == "Accepted" and [v["key"] for v in rows] == [v["key"] for v in reply["declarations"]]
    assert reply["inputHash"] == "sha256:8c1a0b4d96b55070ffbfbb9a7746caa9bc9c9ec28680fe9689f139a3fe83449f"
    assert reply["outputHash"] == "sha256:55e9fd17c551586013455d5197a90d3913b847425c104fdc5d1f3fd1d782052c"
    return {"expectedCount":4096,"count":len(reply["declarations"]),"keyBytes":48,
            "inputHash":reply["inputHash"],"outputHash":reply["outputHash"]}


def review(component, release_id, work):
    oracle = json.loads(PIN.read_bytes())["cases"]
    program = work/"pmm"
    commands = []
    def build(label, source, participant=True, mode="poison", refusal=None):
        argv = ["build",source,"--output",program]
        if participant:
            argv.extend(["--sh3-index",component])
        hooks = work/label
        outcome = cli(argv,expected=refusal,hooks=(hooks,mode))
        commands.append({"command":["sh","aura",*map(str,argv)],"injection":mode,
                         "expected":refusal or "Accepted", "exit":int(refusal is not None),
                         "actual":outcome["diagnostics"][0]["code"] if refusal else outcome["status"]})
        return outcome, events(hooks)
    def verify():
        argv = ["verify",program,"--source",SOURCE,"--build-id",release_id]
        result = cli(argv)
        assert result["buildID"] == release_id
        commands.append({"command":["sh","aura",*map(str,argv)],"exit":0,
                         "expected":"Accepted","actual":result["status"]})
        return result
    def legacy(rows):
        return [r["module"] for r in rows if r["event"] == "legacy"]

    failed, blocked = build("ordinary-blocked",SOURCE,participant=False,refusal="SH3TestLegacyRegistration")
    assert legacy(blocked) == ["buddy","memoryMap"] and not failed["published"] and not program.exists(), blocked
    allowed, logs = build("native-takes-over",SOURCE)
    assert allowed["buildID"] == release_id and allowed["published"] and legacy(logs) == ["buddy","console"], logs
    consumed, = [e["rows"] for e in logs if e["event"] == "consumer"]
    bundle = Path(str(program)+".build")
    receipt = json.loads((bundle/"sh3-index.json").read_bytes())
    assert consumed == oracle["original"]["rows"] == receipt["reply"]["declarations"]
    assert receipt["result"]["declarations"] == consumed
    plan_sir = {name:digest((bundle/name).read_bytes()) for name in ("semantic-plan.json","sir.json")}
    current = published_state(program)
    first_verify = verify()
    initial_run = run_archived_input(program)
    # Duplicate name and malformed params in the SAME definition. Ordinarily duplicate wins before checking params.
    directory = work/"mixed-case"
    shutil.copytree(SOURCE.parent,directory)
    module = directory/"map.cj1"
    model = json.loads(module.read_bytes())
    invalid = deepcopy(model["functions"][0])
    invalid["params"] = "x"
    model["functions"].append(invalid)
    module.write_bytes(canonical(model))
    duplicate, trace = build("native-duplicate",directory/"project.cj1",refusal="DuplicateDefinition")
    diagnostic, = duplicate["diagnostics"]
    local = diagnostic["sh3"]
    expected = oracle["duplicateBadParams"]
    assert legacy(trace) == ["buddy"] and not duplicate["published"], trace
    assert duplicate["lastAccepted"] == expected["localFault"]["lastAccepted"] == "frontend"
    assert local["reply"]["status"] == "DuplicateDefinition" and local["reply"]["at"] == 11
    assert (diagnostic["stage"],diagnostic["detail"],diagnostic["reason"]) == ("semantic","mapCode","DuplicateDefinition")
    assert local["result"]["declarations"] == local["reply"]["declarations"] == expected["rows"]
    after_duplicate = published_state(program)
    assert after_duplicate == current

    corrupt, swapped = build("reordered-reply",SOURCE,mode="swap",refusal="SH3WireReference")
    fault, = corrupt["diagnostics"]
    assert not corrupt["published"] and fault["stage"] == "sh3-wire" and fault["detail"] == "declaration key", fault
    assert legacy(swapped) == ["buddy"] and any(e["event"] == "delivered" and e["mode"] == "swap" for e in swapped)
    after = published_state(program)
    assert current == after and verify() == first_verify
    replay = run_archived_input(program)
    assert initial_run == replay
    return {"format":"AURA.SH3.IndependentReview/1","status":"Accepted","commands":commands,
            "reviewScope":"Independent review of index algorithm, semantic consumer, producer integration and R16 publication",
            "findings":[{"area":"Analysis.__init__ with scalar-fp","defect":"scalar_fp.register shadowed the native registration callback",
                         "fix":"Keep scalar registration distinct from the per-module callback; exercise F64 name in active profile",
                         "regression":"tests/core1/sh3_order.py:extended_profile"},
                        {"area":"terminal index diagnostics","defect":"flipping one reply word between Content and DuplicateDefinition preserved a valid-looking reference",
                         "observedBefore":["false DuplicateDefinition for a fresh name","false InvalidCore1CJ1 for an occupied name"],
                         "fix":"validate the single reported failure against the live namespace after installing its prefix",
                         "regression":"tests/core1/sh3_order.py"}],
            "observations":{"trustSource":PINS.relative_to(ROOT).as_posix()+"#indexed.buildID","trustedBuildID":release_id,
                            "saturatedNamespace":saturated_namespace(component),
                            "ordinaryRegistration":legacy(blocked),"nativeRegistrationOfOtherModules":legacy(logs),
                            "component":receipt["authority"]["admissionID"],"nativeReplyHash":receipt["reply"]["outputHash"],
                            "nextModuleReadRows":consumed,"verifiedPlanAndSIR":plan_sir,
                            "mixedDefect":{"moduleSHA":digest(module.read_bytes()),"expected":expected["localFault"],
                                           "code":diagnostic["code"],"detail":diagnostic["detail"],"stage":diagnostic["stage"],
                                           "lastAccepted":duplicate["lastAccepted"],"nativeStatus":local["reply"]["status"],
                                           "firstConflict":local["reply"]["at"],"prefix":local["reply"]["declarations"]},
                            "permutation":{"mode":"swap two returned records and renumber both positions",
                                           "expected":"SH3WireReference","actual":fault},
                            "before":current,"afterMixedDefect":after_duplicate,"afterPermutation":after,
                            "externalVerifyBeforeAndAfter":first_verify,"archivedRunBeforeAndAfter":replay}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    pin = json.loads(PINS.read_bytes())["indexed"]["buildID"]
    with TemporaryDirectory(prefix="sh3-review-") as directory:
        report = review(args.component.absolute(),pin,Path(directory))
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("SH3 independent poison, duplicate, reordered reply, previous publication and replay passed.")
