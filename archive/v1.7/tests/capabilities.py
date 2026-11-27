"""Exercise the owner capability boundary and the independent intent oracle using verify."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile


REQUEST = {"order": "o-1", "amount": 8}
CALLBACK = {"order": "o-1", "amount": 8, "operation": "a" * 64,
            "status": "success", "receipt": "test-receipt"}
OLD = ["var", "state"]
INPUT = ["var", "input"]
ONE = ["list", "Debit", INPUT]


def model():
    return {
        "format": "AURA17", "stateType": "Int", "initial": 7, "functions": {},
        "types": {"Debit": {"order": "Text", "amount": "Int"},
                  "Reply": {"operation": "Text", "order": "Text", "amount": "Int",
                            "status": "Text", "receipt": "Text"}},
        "capabilities": {"payment": {"adapter": "test-payment-v1", "request": "Debit",
                                     "resultEvent": "receive", "minAmount": 2, "maxAmount": 99}},
        "events": {"pay": {"input": "Debit", "result": "Int", "capability": "payment", "intents": ONE,
                           "next": ["add", OLD, ["lit", "Int", 1]], "out": OLD},
                   "receive": {"input": "Reply", "result": "Text", "next": OLD, "out": ["get", INPUT, "status"]}},
        "contract": {"cases": [{"name": "payment", "steps": [
            {"event": "pay", "input": REQUEST, "expect": 7, "state": [{"path": [], "equals": 8}],
             "intents": [REQUEST]},
            {"event": "receive", "input": CALLBACK, "expect": "success"}]}], "properties": []},
    }


def main(exe):
    count = 0
    with tempfile.TemporaryDirectory(prefix="aura17-capabilities-") as directory:
        path = Path(directory) / "model.json"

        def verify(label, candidate, code=0, *lines):
            nonlocal count
            path.write_text(json.dumps(candidate), encoding="utf-8")
            result = subprocess.run([exe, "-", "verify", str(path)], capture_output=True,
                                    encoding="utf-8", timeout=90)
            expected = lines or ("SCENARIOS=PASS",)
            if result.returncode != code or any(line not in result.stdout for line in expected):
                raise AssertionError(f"{label}: expected {code} {expected}\n{result.stdout}{result.stderr}")
            print("PASS", label)
            count += 1

        def variant():
            return copy.deepcopy(model())

        def first(m):
            return m["contract"]["cases"][0]["steps"][0]

        verify("owner-named request and result event", model())
        m = variant()
        del m["capabilities"], m["events"]["pay"]["intents"], m["events"]["pay"]["capability"], first(m)["intents"]
        verify("pure model does not require an adapter", m)
        for field in ("intents", "capability"):
            m = variant()
            del m["events"]["pay"][field]
            verify(f"missing {field} rejected", m, 2, "STRUCTURE=FAIL")
        m = variant()
        m["capabilities"]["network"] = m["capabilities"]["payment"]
        verify("closed capability registry", m, 2, "STRUCTURE=FAIL unknown capability")
        m = variant()
        m["events"]["pay"]["capability"] = "other"
        verify("undeclared event authority", m, 2, "STRUCTURE=FAIL", "undeclared capability")
        for key, value, diagnostic in (
            ("adapter", "unregistered", "STRUCTURE=FAIL"),
            ("minAmount", 0, "STRUCTURE=FAIL"),
            ("maxAmount", 1, "STRUCTURE=FAIL"),
            ("request", "Int", "TYPES=FAIL"),
            ("resultEvent", "absent-handler", "STRUCTURE=FAIL"),
            ("resultEvent", "pay", "external result event cannot generate intents"),
        ):
            m = variant()
            m["capabilities"]["payment"][key] = value
            verify(f"invalid binding {key}={value}", m, 2, diagnostic)
        m = variant()
        m["types"]["Reply"]["status"] = "Int"
        verify("malformed external outcome schema", m, 2, "TYPES=FAIL", "external result schema mismatch")
        m = variant()
        m["types"]["Debit"]["extra"] = "Bool"
        verify("request has surplus authority parameter", m, 2, "TYPES=FAIL", "request schema mismatch")
        m = variant()
        m["events"]["pay"]["intents"] = ["if", ["lit", "Bool", True], ONE, ["list", "Int"]]
        verify("unreachable intent branch still type-checked", m, 2, "TYPES=FAIL")
        m = variant()
        m["events"]["pay"]["intents"] = ["call", "socket"]
        verify("no calls to undeclared adapter primitives", m, 2, "STRUCTURE=FAIL unknown function")
        m = variant()
        del first(m)["intents"]
        verify("owner has to state expected intentions", m, 2, "STRUCTURE=FAIL", "requires expected intents")
        m = variant()
        m["contract"]["cases"][0]["steps"][1]["intents"] = [REQUEST]
        verify("callback cannot expect a payment intention", m, 2, "TYPES=FAIL", "no declared capability")
        m = variant()
        first(m)["intents"] = [{"order": "o-1", "amount": -4}]
        verify("invalid oracle parameters", m, 2, "TYPES=FAIL", "reject:intent-amount")
        m = variant()
        m["events"]["pay"]["intents"] = ["list", "Debit", ["with", INPUT, "amount", OLD]]
        verify("counterexample identifies expected and actual requests", m, 2, "SCENARIOS=FAIL",
               'expected=[{"amount":8,"order":"o-1"}]', 'actual=[{"amount":7,"order":"o-1"}]',
               "observation=intents")
        first(m)["intents"][0] = dict(REQUEST, amount=7)
        verify("intents and output observe same pre-step state", m)
        m = variant()
        m["events"]["pay"]["intents"] = ["list", "Debit"]
        first(m)["intents"] = []
        verify("event may request no action", m)
        for field, value, diagnostic in (
            ("order", "", "reject:intent-order"), ("amount", 1, "reject:intent-amount"),
            ("amount", 100, "reject:intent-amount"), ("count", 2, "reject:intent-count"),
        ):
            m = variant()
            steps = m["contract"]["cases"][0]["steps"]
            bad = dict(REQUEST)
            if field == "count":
                m["events"]["pay"]["intents"] = ["list", "Debit", INPUT, INPUT]
            else:
                bad[field] = value
            steps[0] = {"event": "pay", "input": bad, "error": diagnostic}
            steps[1]["state"] = [{"path": [], "equals": 7}]
            verify(f"{field}={value!r} rejects whole step", m, 0, "expected=yes", "SCENARIOS=PASS")
        for amount in (2, 99):
            m = variant()
            bounded = dict(REQUEST, amount=amount)
            first(m).update(input=bounded, intents=[bounded])
            verify(f"inclusive owner boundary {amount}", m)
        for status in ("unknown", "refused", "success", "bogus"):
            m = variant()
            reply = m["contract"]["cases"][0]["steps"][1]
            reply["input"]["status"] = status
            if status == "bogus":
                del reply["expect"]
                reply["error"] = "reject:result-status"
            else:
                reply["expect"] = status
            verify(f"external result status {status}", m)
    print(f"Passed {count} V1.7 capability checks.")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
