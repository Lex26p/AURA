"""Probe the W2→W3 trust boundary using two independently pinned projects."""
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from w1.frontend import load
from w1.testdata import publish, reseal_snapshot
from w1.wire import cj1
from w2.artifact import sir_hash
from w2.semantic import compile_result
from w2.tests import programs as fixtures
from w3.api import build, validate
from w3.wire import Problem, oir_hash, read_oir


def expect_code(run, code):
    try:
        run()
    except Problem as exc:
        if exc.code == code:
            return exc.report()
        raise
    raise AssertionError("expected " + code)


def exercise():
    client_module, sensor = fixtures.chain()["modules"]
    provider = fixtures.package("provider", [sensor], owner="sensor", entry="touch")
    route = client_module["imports"][0]
    route.update(interface=cj1.digest("interface", cj1.public_view(sensor, "api", "provider")), dependency="sensorLib")
    client = fixtures.package("client", [client_module])
    client["snapshot"]["locks"] = [{"dependency": "sensorLib", "project": "provider", "module": "sensor",
                                   "slot": route["slot"], "view": "api", "interface": route["interface"],
                                   "revision": provider["revisionID"]}]
    reseal_snapshot(client)
    with tempfile.TemporaryDirectory() as temp:
        publish(temp, provider)
        publish(temp, client, generation=2)
        pinned = load(temp, revision=client["revisionID"])
        replacement = publish(temp, fixtures.branch(), generation=3)
        semantic = compile_result(pinned)
    product = build(semantic)
    target = product.model()
    source = semantic.model()
    heads = {p["input"]["id"]: {"root": p["root"], "revision": p["revision"]} for p in source["projects"]}
    assert len(heads) == 2
    for fn in target["functions"]:
        for block in fn["blocks"]:
            for n in [*block["operations"], block["terminator"]]:
                o = n["origin"]
                assert o["root"] == heads[o["project"]]["root"] and o["revision"] == heads[o["project"]]["revision"]
    with patch("w3.graph.build_function", side_effect=AssertionError("builder called during validation")), \
            patch("w3.dependencies.decorate", side_effect=AssertionError("forward pass called during validation")), \
            patch("w1.frontend.load", side_effect=AssertionError("unexpected source opening")):
        answer = validate(target, source, expected_sir_hash=semantic.sir_hash)
    assert answer["status"] == "Accepted", answer
    bad = semantic.model()
    n = bad["functions"][0]["blocks"][0]["terminator"]
    n["op"] = "unknown.next"
    bad["sirHash"] = sir_hash(bad)
    unknown_op = expect_code(lambda: build(bad, expected_sir_hash=semantic.sir_hash), "UnknownRequiredOp")
    fake = replace(semantic, root="sha256:" + "0"*64)
    fake_handle = expect_code(lambda: build(fake), "SnapshotMismatch")
    damaged = product.model()
    node = next(f for f in damaged["functions"] if f["id"][0] == "provider")["blocks"][0]["terminator"]
    node["origin"]["root"] = heads["client"]["root"]
    damaged["oirHash"] = oir_hash(damaged)
    foreign = validate(damaged, semantic)
    assert foreign["diagnostic"]["code"] == "InvalidOrigin", foreign
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp)/"graph.oir"
        output.write_bytes(product.export_result() + b"\n")
        syntax = expect_code(lambda: read_oir(output), "InvalidOIR")
    without_pin = validate(damaged, source)
    assert without_pin["diagnostic"]["code"] == "InvalidOrigin", without_pin
    without_source = validate(target, expected_sir_hash="sha256:" + "0"*64)
    assert without_source["diagnostic"]["code"] == "SnapshotMismatch", without_source
    return {"projects": heads, "newHead": replacement["revision"], "removedOriginalStore": True,
            "disabledBuilder": answer, "foreignOrigin": foreign, "forgedHandle": fake_handle,
            "unknownOp": unknown_op, "noncanonicalFile": syntax,
            "badGraphWithoutPin": without_pin, "wrongDigestWithoutSource": without_source}


if __name__ == "__main__":
    print(json.dumps(exercise(), sort_keys=True))
