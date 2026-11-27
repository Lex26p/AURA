"""Verify W8.3 evidence before issuing a scoped differential receipt or accepting it again."""
import argparse
from collections import Counter
import gzip
import hashlib
import itertools
import json
from pathlib import Path
import subprocess

import check_migration as migration
from cj1_validation_identity import CHECKPOINT, REGISTRY, ROOT, anchored, entry, identify, sha

EVIDENCE = ROOT / "evidence/bootstrap/w8.3"
RECEIPT = "validation.json"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_bytes((json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode())
    temporary.replace(path)


def file_hash(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def historical_files():
    # Verify exact Git blob bytes for the previously published validation sources and evidence.
    paths = ["native/cj1", "evidence/bootstrap", "tests", "fixtures/migration", "docs/W8.2.md",
             "W8.1_ACCEPTANCE.md", "docs/bootstrap-migration.md", "aura-core0", "tools/restore_rc1.py"]
    records = subprocess.check_output(["git", "ls-tree", "-r", "-z", CHECKPOINT, "--", *paths], cwd=ROOT)
    count = 0
    for record in filter(None, records.split(b"\0")):
        meta, name = record.split(b"\t", 1)
        _, kind, oid = meta.split()
        data = (ROOT / name.decode()).read_bytes()
        blob = b"blob " + str(len(data)).encode() + b"\0" + data
        migration.require(kind == b"blob" and hashlib.sha1(blob).hexdigest() == oid.decode(), name.decode())
        count += 1
    return count


def baseline():
    from migration_probe import probe
    identity = identify()
    registry = migration.read("manifests/migration.json")
    smoke = probe()
    return {"status": "Accepted", "checkpoint": CHECKPOINT, "previousGitBlobs": historical_files(),
            "rc1ReleaseFiles": migration.verify_baseline(registry), "recovery": migration.verify_git_recovery(),
            "pythonFunctionHash": identity["pythonFunctionHash"], "referenceFrames": migration.check_token(),
            "F-modules": smoke}


def verify_ledger(folder, campaign, identity):
    """Regenerate the inputs and reconcile every saved row, without invoking the native worker."""
    import differential_cj1 as suite
    from native_cj1 import numeric_oracle
    from migration_contract import ERROR, request, response

    count = campaign["generatedRequested"]
    migration.require(100_000 <= count <= 1_000_000 and count == campaign["generatedCompleted"], "campaign size")
    migration.require(campaign["generator"] == suite.GENERATOR and campaign["oneRequestPerELFProcess"] is True,
                      "generator or process model")
    fixed = suite.fixtures()
    generated = (suite.generated(i, campaign["seed"]) for i in range(count))
    classes, outcomes, causes = Counter(), Counter(), Counter()
    distinct = set()
    rows = 0
    with gzip.open(folder / "observations.jsonl.gz", "rb") as stream:
        for case, encoded in zip(itertools.chain(fixed, generated), stream, strict=True):
            row = json.loads(encoded)
            raw = isinstance(case.data, bytes)
            data = case.data if raw else case.data.encode("utf8")
            token = data.decode("latin1") if raw else case.data
            expected = numeric_oracle(token)
            wanted = response(expected).hex()
            frame = (b"A8RQ\x01\x01" + bytes((len(data), 0)) + data.ljust(10, b"\0")
                     if raw else request(token))
            is_error = expected == ERROR
            cause = None
            if is_error:
                cause = "Lexical"
                if len(token) == 10 and token.isascii() and token.isdecimal() and token[0] != "0":
                    cause = "MultiplyOverflow" if token[:9] > "429496729" else "AddOverflow"
            migration.require((row["id"], row["seed"], row["class"], row["kind"], row["inputHex"]) ==
                              (case.test_id, case.seed, case.category, "raw" if raw else "text", data.hex()),
                              ("input inventory", case.test_id))
            migration.require(row["python"] == row["oracle"] == row["aura"] == expected and
                              row["pythonException"] == ("ValueError" if is_error else None) and
                              row["auraValue"] == (None if is_error else expected), ("semantics", case.test_id))
            migration.require(row["buildValidationID"] == identity["ValidationID"] and
                              row["requestHex"] == frame.hex() and row["oracleWire"] == row["wire"] == wanted
                              and (row["exit"], row["signal"], row["stderr"], row["diagnostic"]) == (0, None, "", None)
                              and row["match"] is True and row["differences"] == []
                              and row["oracleCause"] == cause, ("wire/cause", case.test_id))
            if case.expected is not None:
                migration.require(case.expected == expected, ("fixture", case.test_id))
            if case.golden is not None:
                migration.require(case.golden == (frame.hex(), wanted), ("golden", case.test_id))
            classes[case.category] += 1
            outcomes[ERROR if is_error else "Ok"] += 1
            causes[row["oracleCause"] or "Ok"] += 1
            distinct.add((raw, data))
            rows += 1
    migration.require(rows == campaign["total"] == count + len(fixed)
                      and len(fixed) == campaign["fixedCompleted"] and campaign["countsByInputClass"] == classes
                      and campaign["countsByOracleResult"] == outcomes and campaign["mismatches"] == 0
                      and campaign["countsByOracleCause"] == {k: v for k, v in causes.items() if k != "Ok"}
                      and len(distinct) == campaign["distinctInputsByKindAndBytes"],
                      "campaign totals")
    return {"inputs": rows, "fixed": len(fixed), "generated": count, "seed": campaign["seed"],
            "generator": campaign["generator"], "distinctInputsByKindAndBytes": campaign["distinctInputsByKindAndBytes"],
            "outcomes": dict(outcomes), "oracleCauses": dict(causes), "classes": dict(classes), "discrepancies": 0}


def fixture_inventory(folder):
    from differential_cj1 import fixtures
    items = []
    with gzip.open(folder / "observations.jsonl.gz", "rb") as stream:
        for case, line in zip(fixtures(), stream):
            row = json.loads(line)
            migration.require(row["id"] == case.test_id and row["seed"] is None, "fixture order")
            item = {k: row[k] for k in ("id", "class", "kind", "inputHex", "requestHex", "oracle", "wire")}
            if isinstance(case.data, str):
                item["text"] = case.data
            items.append(item)
    return items


def qualify(folder):
    identity = identify()
    campaign, protocol, performance, rebuild, old = (
        read(folder / (name + ".json")) for name in ("campaign", "protocol", "performance", "rebuild", "baseline"))
    for report in (campaign, protocol, performance, rebuild, old):
        migration.require(report["status"] == "Accepted", "incomplete supporting campaign")
    for component in (campaign["component"], protocol["identity"], performance["component"], rebuild["component"]):
        migration.require(component == identity, "evidence concerns another component")
    for report in (campaign, protocol):
        for path, digest in report["sources"].items():
            migration.require(file_hash(migration.workspace_file(path)) == digest, path)
    for report in (performance, rebuild):
        migration.require(report["runnerHash"] == file_hash(ROOT / "tests/differential_cj1_platform.py"), "platform suite")
    for name in ("observations.jsonl.gz", "counterexamples.json"):
        migration.require(file_hash(folder / name) == campaign["files"][name], name)
    counter = read(folder / "counterexamples.json")
    control = counter["minimizerControl"]
    migration.require(not counter["counterexamples"] and control["reproducible"] and
                      control["original"]["inputHex"] == "317837" and control["minimal"]["inputHex"] == "78",
                      "observed counterexamples or missing negative control")
    required_edges = {"1x7": "lexicalFailure", "5000000000": "productFailure",
                      "4294967296": "sumFailure", "4294967295": "returnValue"}
    traces = {row["token"]: row for row in protocol["traces"]}
    machine = read(folder / "native-trace.json")
    migration.require(machine["status"] == "Accepted" and machine["identity"] == identity and
                      machine["fixtureAndObserverHash"] == file_hash(ROOT / "tests/differential_cj1_native_trace.py"),
                      "native observation provenance")
    observed = {row["token"]: row for row in machine["cases"]}
    migration.require(observed.keys() == required_edges.keys(), "native trace coverage")
    for token, edge in required_edges.items():
        migration.require(traces[token]["sourceModelEdge"] == edge and edge in traces[token]["sourceModelNodeVisits"],
                          ("trace", token))
        actual = observed[token]
        visits = [event[0] for event in actual["visits"]]
        migration.require(actual["inferiorImageHash"] == identity["ELFHash"] and actual["workerExit"] == 0
                          and actual["stderrHex"] == "" and actual["stdoutHex"] == traces[token]["nativeWire"]["responseHex"]
                          and visits[-1] == edge and all(visits.count(k) == v for k, v in
                          traces[token]["sourceModelCounts"].items()), ("machine/source trace", token))
    repeats = protocol["repeatability"]
    migration.require(len({r["seed"] for r in repeats}) >= 3 and len({r["cwd"] for r in repeats}) >= 3 and
                      len({r["observationHash"] for r in repeats}) == 1, "repeatability")
    transport = protocol["wire"]
    migration.require(all(row["attempt"]["exitCode"] == 64 and row["attempt"]["responseHex"] == ""
                          for row in transport["malformedRequests"]) and len(transport["malformedRequests"]) >= 12
                      and transport["swappedEndianPeer"]["semanticMismatchDetected"], "transport")
    peers = {r["case"]: r["attempt"] for r in transport["controlledPeers"]}
    for case, reason in (("short", "TruncatedOutput"), ("descendant-holds-stdout-after-leader-exit", "Timeout"),
                         ("signal", "WorkerFailure"), ("closed-stdin-during-write", "TransportFailure"),
                         ("tag", "InvalidFrame"), ("cpu-limit", "ResourceLimitExceeded")):
        migration.require(peers[case]["reason"] == reason and peers[case]["value"] is None, case)
    io = transport["realIO"]
    migration.require(len(peers) >= 19 and io["EOFRequired"] and len(io["shortClientWriteSizes"]) > 1
                      and sum(io["shortClientWriteSizes"]) == 18 and io["injectedTransportProbe"].startswith("6/6")
                      and io["shortClientWriteAttempt"]["responseHex"] == io["response"]
                      and transport["unexpectedExit"]["reason"] == "WorkerFailure", "short I/O or process faults")
    migration.require(len(protocol["decoder"]) >= 13 and all(row["bootstrap"] == row["testProjection"]
                      for row in protocol["decoder"]), "decoder diagnostics")
    migration.require(len(rebuild["builds"]) == 2 and all(b["buildID"] == identity["BuildID"]
                      and b["files"]["worker"] == identity["ELFHash"] for b in rebuild["builds"]), "clean builds")
    migration.require(performance["sameMachineAsW82"] and performance["directABI"]["objectHash"] == identity["ObjectHash"]
                      and performance["directABI"]["count"] >= 100, "ABI/performance")
    smoke = old["F-modules"]["newValidation"]
    migration.require(old["checkpoint"] == CHECKPOINT and old["rc1ReleaseFiles"] == old["recovery"]["total"]
                      and old["pythonFunctionHash"] == identity["pythonFunctionHash"] and smoke["status"] == "Accepted"
                      and smoke["observed"]["exitCode"] == 109, "historical bootstrap")
    summary = verify_ledger(folder, campaign, identity)
    migration.require(read(folder / "fixtures.json") == fixture_inventory(folder), "fixed fixture inventory")
    evidence = ("observations.jsonl.gz", "fixtures.json", "counterexamples.json", "campaign.json", "protocol.json", "native-trace.json",
                "performance.json", "rebuild.json", "baseline.json")
    sources = {"tests/" + name for name in ("validate_differential_cj1.py", "cj1_validation_identity.py",
               "differential_cj1.py", "differential_cj1_platform.py", "differential_cj1_protocol.py", "differential_cj1_native_trace.py",
               "check_migration.py", "migration_probe.py")}
    sources.update(campaign["sources"], protocol["sources"])
    receipt = {"format": "AURA.W8.3.DifferentialValidation/1", "kind": "differential", "status": "Accepted",
               "ComponentID": identity["ComponentID"], "artifactHash": identity["ELFHash"],
               "contractVersion": identity["Contract"], "component": identity, "summary": summary,
               "selection": "bootstrap", "scope": "finite three-way observations; no integration or universal proof",
               "evidence": {n: file_hash(folder / n) for n in evidence},
               "sources": {p: file_hash(ROOT / p) for p in sorted(sources)}}
    receipt["validationID"] = sha(b"aura:w8.3:differential:1\0" + migration.wire(receipt))
    return receipt


def verify_selection(receipt, path):
    previous = json.loads(anchored(REGISTRY))
    registry = migration.read(REGISTRY)
    row = entry(registry)
    relative = "evidence/bootstrap/w8.3/" + RECEIPT
    expected = entry(previous)
    expected["migrationStatus"] = "DifferentiallyValidated"
    expected["ValidationID"] = receipt["validationID"]
    expected["migrationEvidence"]["differential"] = {"path": relative, "sha256": file_hash(path)}
    expected["testCoverage"] = {"path": relative, "scope": "W8.3 finite three-way differential campaign"}
    previous["stage"] = "W8.3"
    previous["repository"]["checkpointRef"] = "refs/tags/aura-w8.3"
    migration.require(registry == previous and row["activeImplementation"] == "bootstrap", "migration selection")
    migration.verify_registry(registry)
    promoted = dict(row, migrationStatus="DefaultAURA", activeImplementation="aura")
    try:
        migration.check_selection(promoted)
    except ValueError as err:
        migration.require("missing integration" in str(err), "unexpected default gate")
    else:
        raise ValueError("differential receipt incorrectly authorized a default switch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("baseline", "fixtures", "issue", "verify"))
    parser.add_argument("--directory", type=Path, default=EVIDENCE)
    args = parser.parse_args()
    if args.command == "baseline":
        args.directory.mkdir(parents=True, exist_ok=True)
        write(args.directory / "baseline.json", baseline())
        print("RC1 and W8.2 baseline Accepted")
    elif args.command == "fixtures":
        write(args.directory / "fixtures.json", fixture_inventory(args.directory))
    else:
        receipt = qualify(args.directory)
        path = args.directory / RECEIPT
        if args.command == "issue":
            write(path, receipt)
        else:
            migration.require(receipt == read(path), "differential receipt changed")
            verify_selection(receipt, path)
        print(receipt["validationID"], receipt["summary"]["inputs"], receipt["status"])
