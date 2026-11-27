"""Acceptance at the parallel value boundary, including failures during publication."""
import json
from pathlib import Path
import sys
import tempfile
from stand import Project, require, save


def event(input_type, output_type, next_state, output):
    return {"input": input_type, "result": output_type, "next": next_state, "out": output}


def profile_model():
    state = ["var", "state"]
    arg = ["var", "input"]
    short = ["lit", "Text", "small"]
    # The JSON quotes occupy two bytes in the canonical value size.
    exact = ["lit", "Text", "x" * 8190]
    too_large = ["lit", "Text", "x" * 8191]
    events = {
        "emit": event("Bool", "Text", state, ["if", arg, too_large, short]),
        "exact": event("Bool", "Text", state, exact),
        "many": event("Bool", "List:Int", state, ["lit", "List:Int", [0] * 256]),
        "expanded": event("Bool", "List:Text", state,
                          ["map", ["lit", "List:Int", list(range(520))], "n", ["lit", "Text", "z" * 8190]]),
        "longReason": event("Bool", "Text", state, ["require", arg, "r" * 8192, short]),
        "publish": event("Text", "Text", state, arg),
        "publishList": event("List:Int", "Text", state, short),
        "publishTextList": event("List:Text", "Text", state, short),
        "oversizedOut": event("Text", "Text", ["lit", "Text", "uncommitted"], too_large),
        "oversizedState": event("Text", "Text", ["lit", "Text", "y" * 32767], short),
    }
    cases = [
        ("big", "emit", True, "publish"),
        ("nodes", "many", True, "publishList"),
        ("expanded-value", "expanded", True, "publishTextList"),
        ("diagnosis", "longReason", False, "publish"),
        ("reducer-out", "emit", False, "oversizedOut"),
        ("reducer-state", "emit", False, "oversizedState"),
        ("boundary", "exact", False, "publish"),
    ]
    return {
        "format": "AURA22", "types": {}, "stateType": "Text", "initial": "before", "functions": {},
        "events": events,
        "contract": {"properties": [], "cases": [{"name": "small", "steps": [
            {"event": "emit", "input": False, "expect": "small"}]}]},
        "parallel": {"workers": 3, "pending": len(cases), "sharedReads": [], "adapterLimits": {},
                     "tasks": [{"id": name, "compute": op, "input": inp, "publish": pub, "after": []}
                               for name, op, inp, pub in cases], "expected": {"state": "before"}},
    }


def check(exe):
    with tempfile.TemporaryDirectory(prefix="aura20-limits-") as folder:
        p = Project(exe, Path(folder))
        p.run("init", save(p.work / "model.json", profile_model()))
        p.run("p-prepare", "bounds", "R1")
        view = p.data("p-execute", "bounds")
        require(view["complete"] and view["state"] == "before" and view["oracle"]["status"] == "pass",
                "oversized publication escaped the transaction")
        rows = {item["task"]:item for item in view["published"]}
        for key in ("big", "nodes", "expanded-value", "diagnosis"):
            require(rows[key]["status"] == "error" and rows[key]["error"] == "resource-limit" and
                    rows[key]["delivery"]["status"] == "skipped", "unbounded computed outcome: " + key)
        for key in ("reducer-out", "reducer-state"):
            require(rows[key]["status"] == "success" and rows[key]["delivery"] ==
                    {"status": "error", "error": "resource-limit"}, "oversized reducer accepted: " + key)
        boundary = rows["boundary"]
        require(boundary["status"] == "success" and len(json.dumps(boundary["value"]).encode()) == 8192 and
                boundary["delivery"] == {"status": "ok", "output": boundary["value"]}, "valid boundary rejected")
        require("published=7" in p.run("p-replay", "bounds"), "incomplete replay")
        require(p.data("p-show", "bounds") == view and p.data("p-execute", "bounds") == view,
                "oversized result left an irrecoverable or uninspectable run")
        print("PASS computed size, node count and error text limits; oversized reducer rolls back atomically")
        print("PASS exact 8192-byte output, seven publications, repeat execute/show/replay")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(strict=True))
