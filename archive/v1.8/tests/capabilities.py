"""Pure B/S/C checks, independent of owner grants and external devices."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


STATE = ["var", "state"]
INPUT = ["var", "input"]
PAY = {"order": "A", "amount": 5}
FILE = {"path": "hello.txt"}


def callback(event, request, status, result):
    return {"event": event, "input": {"operation": "op-example", "request": request,
                                      "status": status, "result": result}, "expect": status}


def model():
    types = {"Debit": {"order": "Text", "amount": "Int"}, "File": {"path": "Text"},
             "Paid": {"receipt": "Text", "code": "Text"},
             "Data": {"content": "Text", "size": "Int", "code": "Text"}}
    caps, events = {}, {}
    for alias, driver, op, request, result, limits in (
            ("cash", "payment-v1", "charge", "Debit", "Paid", {"maxAmount": 9}),
            ("browse", "file-v1", "read", "File", "Data", {"maxBytes": 8}),
            ("size", "file-v1", "stat", "File", "Data", {"maxBytes": 8})):
        name = alias + "Done"
        caps[alias] = {"adapter": driver, "operation": op, "request": request, "result": result,
                       "limits": limits, "resultEvent": name}
        types[name] = {"operation": "Text", "request": request, "result": result, "status": "Text"}
        events[name] = {"input": name, "result": "Text", "next": STATE, "out": ["get", INPUT, "status"]}
    for event, alias, typ in (("pay", "cash", "Debit"), ("collect", "browse", "File")):
        events[event] = {"input": typ, "result": "Int", "next": ["add", STATE, ["lit", "Int", 1]],
                         "out": STATE, "intents": ["list", typ, INPUT], "capability": alias}
    events["collect"]["choices"] = ["browse", "size"]
    tests = [
        {"event": "pay", "input": dict(PAY), "expect": 0, "intents": [dict(PAY)]},
        {"event": "collect", "input": dict(FILE), "expect": 1, "intents": [dict(FILE)], "via": "browse"},
        callback("browseDone", dict(FILE), "success", {"content": "да", "size": 4, "code": "ok"}),
        callback("cashDone", dict(PAY), "refused", {"receipt": "example", "code": "declined"}),
        callback("sizeDone", dict(FILE), "success", {"content": "", "size": 3, "code": "ok"})]
    return {"format": "AURA18", "stateType": "Int", "initial": 0, "types": types, "functions": {},
            "capabilities": caps, "events": events,
            "contract": {"cases": [{"name": "observed", "steps": tests}], "properties": []}}


def main(exe):
    count = 0
    with tempfile.TemporaryDirectory(prefix="aura18-capabilities-") as directory:
        path = Path(directory)/"model.json"

        def verify(label, data, code=0, *words):
            nonlocal count
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            p = subprocess.run([exe, "-", "verify", path], capture_output=True, encoding="utf-8", timeout=15)
            if p.returncode != code or any(w not in p.stdout for w in (words or ("SCENARIOS=PASS",))):
                raise AssertionError(f"{label} failed: {p.returncode}\n{p.stdout}{p.stderr}")
            print("PASS", label)
            count += 1

        def steps(m):
            return m["contract"]["cases"][0]["steps"]

        verify("two descriptors, three operations, nominal aliases, fixed and selected capabilities", model())
        for key, val in (("adapter", "custom"), ("operation", "write"), ("operation", "charge"),
                         ("limits", {"maxBytes": 0}), ("limits", {"maxBytes": 65537}),
                         ("limits", {"maxBytes": True}), ("limits", {"maxBytes": 8, "path": "/"}),
                         ("resultEvent", "absent"), ("resultEvent", "sizeDone")):
            m = model()
            m["capabilities"]["browse"][key] = val
            verify("reject descriptor " + key + "=" + str(val), m, 2, "STRUCTURE=FAIL")
        for cap, field in (("browse", "result"), ("cash", "request")):
            m = model()
            m["capabilities"][cap][field] = "Int"
            verify("nominal " + field + " required", m, 2, "TYPES=FAIL")
        for typ in ("File", "Data", "cashDone"):
            m = model()
            m["types"][typ]["more"] = "Bool"
            verify("reject extra authority channel in " + typ, m, 2, "TYPES=FAIL")
        m = model()
        m["events"]["pay"]["capability"] = "wire"
        verify("cannot emit using undeclared alias", m, 2, "undeclared capability")
        for choices in ([], ["ghost"], ["size"], ["browse", "browse"]):
            m = model()
            m["events"]["collect"]["choices"] = choices
            verify("invalid event choices " + str(choices), m, 2, "STRUCTURE=FAIL")
        m = model()
        m["events"]["collect"]["capability"] = "size"
        verify("same record bound to another operation is observable", m, 2, "SCENARIOS=FAIL", "observation=via")
        m = model()
        del steps(m)[1]["via"]
        verify("contract must specify selected operation", m, 2, "STRUCTURE=FAIL", "via")
        m = model()
        steps(m)[1]["via"] = "cash"
        verify("oracle cannot name unauthorized alternative", m, 2, "STRUCTURE=FAIL")
        m = model()
        steps(m)[1]["intents"] = []
        verify("empty intent must omit its operation", m, 2, "STRUCTURE=FAIL", "via")
        del steps(m)[1]["via"]
        verify("missing emission observed", m, 2, "SCENARIOS=FAIL", "observation=intents")
        m["events"]["collect"]["intents"] = ["list", "File"]
        verify("pure event may emit nothing", m)
        m = model()
        m["events"]["collect"]["intents"] = ["if", ["lit", "Bool", True],
                                              ["list", "File", INPUT], ["list", "Debit"]]
        verify("all intention branches checked", m, 2, "TYPES=FAIL")
        m = model()
        m["events"]["cashDone"].update(choices=["cash"], capability="cash", intents=["list", "Debit"])
        verify("reserved callback is a non-authoring event", m, 2, "STRUCTURE=FAIL", "cannot generate")
        for pathvalue in ("../x", "hello/world", "a\\b", "C:ledger", "foo.", ".", "CON.txt", "nUL",
                          "LPT2.log", ".prefix", "", "a"*121):
            m = model()
            steps(m)[1] = {"event": "collect", "input": {"path": pathvalue}, "error": "reject:intent-path"}
            steps(m)[2]["state"] = [{"path": [], "equals": 1}]
            verify("invalid portable name " + repr(pathvalue), m, 0, "expected=yes", "SCENARIOS=PASS")
        for value in ("report-1.txt", "_", "x"*120):
            m = model()
            steps(m)[1].update(input={"path": value}, intents=[{"path": value}])
            verify("valid portable name " + repr(value), m)
        for amount in (0, 10):
            m = model()
            steps(m)[0] = {"event": "pay", "input": dict(PAY, amount=amount), "error": "reject:intent-amount"}
            steps(m)[1]["expect"] = 0
            verify(f"payment cap rejects {amount}", m, 0, "expected=yes")
        for index, status, result, diagnostic in (
                (2, "success", {"size": 2, "code":"ok", "content":"да"}, "reject:result-file"),
                (2, "success", {"size": 9, "code":"ok", "content":"a"*9}, "reject:result-file"),
                (2, "refused", {"size": 4, "code":"denied", "content":"data"}, "reject:result-file"),
                (2, "unknown", {"size": 0, "code":"ok", "content":""}, "reject:result-file"),
                (4, "success", {"size": 4, "code":"ok", "content":"data"}, "reject:result-file"),
                (3, "refused", {"receipt":"", "code":"declined"}, "reject:result-payment"),
                (3, "success", {"receipt":"x"*257, "code":"ok"}, "reject:result-payment"),
                (3, "unknown", {"receipt":"retained", "code":"unknown"}, "reject:result-payment"),
                (3, "other", {"receipt":"", "code":"unknown"}, "reject:result-status")):
            m = model()
            step = steps(m)[index]
            step["input"].update(status=status, result=result)
            del step["expect"]
            step["error"] = diagnostic
            verify(f"reject inconsistent callback {index} {status} {result['code']}", m, 0, "expected=yes")
    print(f"Passed {count} V1.8 capability checks.")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve(strict=True)))
