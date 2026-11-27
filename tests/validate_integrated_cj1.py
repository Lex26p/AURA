"""Issue or verify the W8.4 integration decision from retained observations and Git sources."""
import argparse
import json
from pathlib import Path
import tempfile

import check_migration as migration
from integration_cj1_regression import ROOT, PARENT, REGISTRY, entry, git, read, sha
from migration_contract import response
from native_cj1 import numeric_oracle

FOLDER = ROOT / "evidence/bootstrap/w8.4"
RECEIPT = FOLDER / "integration.json"
SUBJECT = "cj1-uint-token"
MODES = {"bootstrap", "native", "compare"}
FILES = ("integration-trials.json", "comparisons.jsonl", "compiler.json", "guards.json",
         "performance.json", "regression.json", "w82-branches.json", "w82-rebuild.json")
require = migration.require


def check_trials(trials, ledger, prior):
    require(len(ledger) == trials["comparisonLog"]["count"] and
            sha((FOLDER / "comparisons.jsonl").read_bytes()) == trials["comparisonLog"]["sha256"], "journal")
    for row in ledger:
        stable = {k: v for k, v in row.items() if k not in ("ComparisonID", "PythonDuration", "AURADuration")}
        encoded = json.dumps(stable, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        require(row["ComparisonID"] == sha(encoded), "comparison identity")
        require((row["ValidationID"], row["RevisionID"], row["ELFHash"]) ==
                (prior["validationID"], prior["component"]["SourceRevision"], prior["artifactHash"]), "mixed subject")
        if row["MatchStatus"] == "Mismatch":
            require("token" in row["Counterexample"], "missing counterexample")
        else:
            require(row["MatchStatus"] == "Match" and row["IdentityVerified"] and
                    row["PythonResult"] == row["AURAResult"] and row["PythonError"] == row["AURAError"] and
                    row["WireResponse"] == row["ExpectedWireResponse"] and row["ExitCode"] == 0 and
                    row["Signal"] is None and not row["StderrHex"], "false match")
    fixture = read(ROOT / "fixtures/migration/cj1-uint-token-w8.4.json")
    historical = read(ROOT / fixture["historicalDocuments"])["decoder"]
    cases = [r["case"] for r in [*historical, *fixture["documents"]]]
    require([d["case"] for d in trials["documents"]] == cases, "document inventory or order")
    healthy = 0
    for doc in trials["documents"]:
        modes, tokens = doc["modes"], doc["expectedTokens"]
        require(set(modes) == MODES, doc["case"])
        for mode, outcome in modes.items():
            require(outcome["result"] == modes["bootstrap"]["result"] and
                    outcome["rootValidations"] == modes["bootstrap"]["rootValidations"] and
                    outcome["launchedProcesses"] == (0 if mode == "bootstrap" else len(tokens)) and
                    outcome["originalPythonCalls"] == (0 if mode == "native" else len(tokens)), doc["case"])
        pointer = modes["compare"]["journal"]
        if tokens:
            require(pointer["count"] == len(tokens), "document journal length")
            start = pointer["firstLine"] - 1
            for token, row in zip(tokens, ledger[start:start+len(tokens)], strict=True):
                expected = numeric_oracle(token)
                require(row["InputBytesHash"] == sha(token.encode()) and row["MatchStatus"] == "Match" and
                        row["WireResponse"] == response(expected).hex(), ("oracle", doc["case"], token))
        healthy += len(tokens)
    faults = trials["faults"]
    expected_faults = dict(fixture["faults"])
    require(len(faults) == len(expected_faults) >= 17 and {r["case"] for r in faults} == set(expected_faults),
            "fault coverage")
    for fault in faults:
        modes = fault["modes"]
        require(set(modes) == MODES and modes["native"]["originalPythonCalls"] == 0 and
                modes["bootstrap"]["launchAttempts"] == 0 and
                modes["compare"]["result"] == modes["bootstrap"]["result"], fault["case"])
        expected_error = expected_faults[fault["case"]]
        before_start = fault["case"] in {"missing-elf", "substituted-elf", "wrong-manifest",
                                          "wrong-validation-id", "wrong-protocol"}
        pointer = modes["compare"]["journal"]
        require(pointer["count"] == 1, fault["case"])
        record = ledger[pointer["firstLine"] - 1]
        require(record["MatchStatus"] == "Mismatch" and record["Counterexample"]["token"] == "1" and
                record["AURAError"] == (None if expected_error == "Ok" else expected_error), fault["case"])
        for mode in ("native", "compare"):
            require(modes[mode]["launchAttempts"] == int(not before_start) and
                    modes[mode]["launchedProcesses"] == int(not before_start and fault["case"] != "start-failure"),
                    ("fault launches", fault["case"]))
        if expected_error != "Ok":
            require(modes["native"]["result"].get("code") == expected_error, ("fault class", fault["case"]))
    control = trials["controls"]["sameDecodedValueDifferentBytes"]["journal"]
    wire_control = ledger[control["firstLine"] - 1]
    require(wire_control["MatchStatus"] == "Mismatch" and wire_control["PythonResult"] == wire_control["AURAResult"]
            and wire_control["ExpectedWireResponse"] != wire_control["WireResponse"], "exact-wire control")
    seal = trials["sealedImage"]
    require(len(seal["callsAfterReplacement"]) == 2 and seal["nextScope"]["code"] == "IdentityMismatch"
            and seal["nextScopeLaunchAttempts"] == 0 and
            all(x["executedHash"] == prior["artifactHash"] and x["sealBits"] & 15 == 15
                for x in seal["callsAfterReplacement"]), "sealed fd")
    return {"documents": len(trials["documents"]), "healthyComparisons": healthy, "faults": len(faults),
            "journalRows": len(ledger), "controlledMismatches": sum(r["MatchStatus"] == "Mismatch" for r in ledger)}


def decide(commit):
    historical = json.loads(git("show", PARENT + ":" + REGISTRY))
    previous = entry(historical)
    proof = previous["migrationEvidence"]["differential"]
    require(sha((ROOT / proof["path"]).read_bytes()) == proof["sha256"], "W8.3 qualification")
    prior = read(ROOT / proof["path"])
    require(prior["validationID"] == previous["ValidationID"] and prior["summary"]["inputs"] == 1000160,
            "W8.3 subject")
    trials = read(FOLDER / FILES[0])
    ledger = [json.loads(x) for x in (FOLDER / FILES[1]).read_bytes().splitlines()]
    for name in FILES:
        if name.endswith(".json"):
            require(read(FOLDER / name)["status"] == "Accepted", name)
    summary = check_trials(trials, ledger, prior)
    compiler = read(FOLDER / "compiler.json")
    require(set(compiler["modes"]) == MODES | {"default"}, "missing CLI mode")
    for mode, row in compiler["modes"].items():
        require(row["elf"] == "sha256:66b577962cb9d3cc8ccd3df56796786c5fb4f2dc272fc30b15d269bd268f0625" and
                (row["exitCode"], row["stdoutHex"], row["stderrHex"]) == (109, "", ""), mode)
        for command, run in row["commands"].items():
            require(run["artifactHash"] == row["elf"] and run["status"] == "Accepted" and
                    run["stages"] == dict.fromkeys(("frontend","sir","oir","mir","assembly","object","elf","execution"),
                                                   "Accepted"), (mode, command))
            if mode == "native":
                full = dict(run["qualification"])
                require(full.pop("validationID") == run["validationID"] ==
                        sha(b"aura:w7:validation:1\0" + migration.wire(full)), "published W7 receipt")
                w6 = dict(full["w6"])
                require(w6.pop("validationID") == sha(b"aura:w6:evidence:1\0" + migration.wire(w6))[7:] and
                        w6["status"] == "Accepted" and w6["artifactHash"] == row["elf"], "nested W6 receipt")
    perf = read(FOLDER / "performance.json")
    require(len(perf["documents"]) >= 6, "performance inputs")
    for case, modes in perf["documents"].items():
        require(set(modes) == MODES and all(r["documentTiming"]["count"] >= 100 for r in modes.values()) and
                len({r["observationHash"] for r in modes.values()}) == 1, case)
    regression = read(FOLDER / "regression.json")
    require(set(regression["rawReports"]) == {"w0.json", "w82-suite.json"} and
            all(sha((FOLDER / name).read_bytes()) == expected for name, expected in regression["rawReports"].items()),
            "W0/W8.2 raw regression reports")
    require(regression["W8.3"]["total"] == 1000160 and regression["W8.3"]["mismatches"] == 0 and
            regression["rc1ReleaseFiles"] == 3497 and regression["W8.3ValidationID"] == prior["validationID"],
            "regressions")
    sources = set(trials["sources"]) | set(perf["sourceHashes"]) | {
        "aura-core0", "native/cj1/config.py", "tests/integration_cj1_compiler.py", "tests/integration_cj1_guards.py",
        "tests/integration_cj1_regression.py", "tests/validate_integrated_cj1.py",
        "tests/integrated_cj1_performance.py", "tests/integrated_cj1_costs.c"}
    hashes = {p: sha((ROOT / p).read_bytes()) for p in sorted(sources)}
    require(all(hashes[p] == expected for p, expected in trials["sources"].items()), "changed trial sources")
    require(all(hashes[p] == expected for p, expected in perf["sourceHashes"].items()), "changed performance sources")
    for path, fingerprint in hashes.items():
        require(sha(git("show", commit + ":" + path)) == fingerprint, ("Git source", path))
    receipt = {"format": "AURA.W8.4.Integration/1", "kind": "integration", "status": "Accepted",
               "ComponentID": SUBJECT, "contractVersion": prior["contractVersion"], "default": "bootstrap",
               "selectable": ["bootstrap", "native", "compare"], "artifactHash": prior["artifactHash"],
               "component": prior["component"], "priorValidationID": prior["validationID"],
               "sourceCommit": commit, "previousCommit": PARENT, "acceptedRef": "refs/tags/aura-w8.4",
               "summary": summary, "sources": hashes,
               "evidence": {p: sha((FOLDER / p).read_bytes()) for p in FILES},
               "scope": "finite W8.4 integration in Core0 RC1 on linux-x64/1; default remains Python"}
    receipt["validationID"] = sha(b"aura:w8.4:integration:1\0" + migration.wire(receipt))
    return receipt


def selection(receipt):
    old = json.loads(git("show", PARENT + ":" + REGISTRY))
    old["stage"] = "W8.4"
    old["repository"]["checkpointRef"] = receipt["acceptedRef"]
    row = entry(old)
    row["migrationStatus"] = "Integrated"
    row["migrationEvidence"]["integration"] = {
        "path": RECEIPT.relative_to(ROOT).as_posix(), "sha256": sha(RECEIPT.read_bytes())}
    row["integrationValidationID"] = receipt["validationID"]
    require(read(ROOT / REGISTRY) == old, "unexpected change in live migration selection")
    migration.verify_registry(old)
    try:
        migration.check_selection(dict(row, migrationStatus="DefaultAURA", activeImplementation="aura"))
    except ValueError as e:
        require("missing defaultDecision" in str(e), "owner decision")
    else:
        raise ValueError("integration authorized default")


def live_decoder():
    """Exercise the published registry, including the post-promotion receipt gate."""
    from native.cj1.decoder import configured_decoder
    from w1.wire import Where, decode
    raw = (ROOT / "w5/examples/F-modules.cj1").read_bytes()
    reference = decode(raw, Where())
    with tempfile.TemporaryDirectory(prefix="aura-w84-registry-") as directory:
        journal = Path(directory) / "compare.jsonl"
        for mode in ("bootstrap", "native", "compare"):
            with configured_decoder(mode, log_path=journal if mode == "compare" else None) as route:
                require(decode(raw, Where()) == reference, ("current decoder", mode))
                counts = route.summary()
                require(counts["tokens"] > 0 and counts["mismatches"] == 0 and
                        counts["nativeProcesses"] == (0 if mode == "bootstrap" else counts["tokens"]),
                        ("current selection", mode))
        require(len(journal.read_bytes().splitlines()) == counts["tokens"], "current comparison journal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("issue", "verify"))
    parser.add_argument("--source-commit")
    args = parser.parse_args()
    if args.action == "issue" and not args.source_commit:
        parser.error("issue requires --source-commit")
    commit = args.source_commit or read(RECEIPT)["sourceCommit"]
    result = decide(commit)
    if args.action == "issue":
        RECEIPT.write_bytes((json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode())
    else:
        require(result == read(RECEIPT), "retained integration receipt changed")
        selection(result)
        live_decoder()
    print(result["validationID"], result["summary"], "Accepted")
