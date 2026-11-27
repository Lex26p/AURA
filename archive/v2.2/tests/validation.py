"""Independent acceptance tests for type rules, bounds and scenario diagnostics."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


def integer(n):
    return ["lit", "Int", n]


def boolean(value):
    return ["lit", "Bool", value]


def variable(name):
    return ["var", name]


def loop(seed, limit, condition, body):
    return ["iterate", "i", seed, limit, condition, body]


def manifest(expr, steps, *, result="Int"):
    return {
        "format": "AURA22",
        "types": {},
        "stateType": "Int",
        "initial": 0,
        "functions": {},
        "events": {"calc": {"input": "Int", "result": result,
                            "next": ["add", variable("state"), integer(1)], "out": expr}},
        "contract": {"cases": [{"name": "trial", "steps": [
            {"event": "calc", **step} for step in steps]}], "properties": []},
    }


def main(exe):
    checked = 0
    zero = integer(0)
    one = integer(1)
    i = variable("i")
    data = variable("input")
    increment = ["add", i, one]
    until_input = ["lt", i, data]
    success = [{"input": 2, "expect": 2}]
    with tempfile.TemporaryDirectory(prefix="aura19-validation-") as directory:
        path = Path(directory) / "input.json"

        def verify(label, model, code, *lines):
            nonlocal checked
            path.write_text(json.dumps(model, ensure_ascii=False), encoding="utf-8")
            response = subprocess.run([exe, "-", "verify", str(path)], capture_output=True,
                                      encoding="utf-8", timeout=120)
            if response.returncode != code or any(line not in response.stdout for line in lines):
                raise AssertionError(f"{label}: expected exit={code} and {lines}, got "
                                     f"exit={response.returncode}\n{response.stdout}{response.stderr}")
            checked += 1
            print(f"PASS {label}")

        bounded = loop(zero, data, until_input, increment)
        cases = [{"input": 0, "expect": 0},
                 {"input": 2, "expect": 2, "state": [{"path": [], "equals": 2}]},
                 {"input": -1, "error": "invalid-limit"},
                 {"input": 1, "expect": 1, "state": [{"path": [], "equals": 3}]}]
        verify("Predicate precedes bound, negative bound is a domain error; rollback holds",
               manifest(bounded, cases), 0, "STRUCTURE=PASS", "TYPES=PASS", "PROVED iterate-bound sites=1",
               'EXECUTION_ERROR case="trial" step=3 event="calc" code="invalid-limit" expected=yes',
               "OUTCOMES execution-errors=1 resource-limits=0", "UNKNOWN whether iteration limits",
               "SCENARIOS=PASS cases=1 steps=4")
        explicit_bound = loop(zero, one, until_input, increment)
        verify("Insufficient local bound produces a resource outcome and preserves state",
               manifest(explicit_bound, [{"input": 2, "error": "iteration-limit"},
                                         {"input": 1, "expect": 1, "state": [{"path": [], "equals": 1}]}]),
               0, 'RESOURCE_LIMIT case="trial" step=1 event="calc" code="iteration-limit" expected=yes',
               "OUTCOMES execution-errors=0 resource-limits=1", "SCENARIOS=PASS")
        verify("Unexpected resource refusal produces a counterexample",
               manifest(explicit_bound, success), 2, 'code="iteration-limit" expected=no',
               'SCENARIOS=FAIL case="trial" step=1 event="calc" input=2 expected=2 actual=error "iteration-limit"')

        for label, expr, detail in [
            ("Unknown limit type", loop(zero, boolean(True), until_input, increment), "expected Int"),
            ("Predicate must be Bool", loop(zero, data, i, increment), "iterate predicate expected Bool"),
            ("Accumulator type invariant", loop(zero, data, until_input, boolean(True)),
             "iterate accumulator expected Int"),
            ("Initializer is outside binder", loop(i, data, until_input, increment), "unbound variable i"),
            ("Limit is outside binder", loop(zero, i, until_input, increment), "unbound variable i"),
            ("Both lazy disjunction operands checked", ["or", boolean(True), one], "expected Bool"),
            ("Quotient operand type", ["quot", integer(9), boolean(False)], "expected Int"),
            ("Remainder operand type", ["rem", boolean(False), one], "expected Int"),
            ("Fallback branch checked even on success", ["recover", one, "missing-key", boolean(True)],
             "expected Int"),
        ]:
            verify(label, manifest(expr, success), 2, "STRUCTURE=PASS", "TYPES=FAIL",
                   detail, "SCENARIOS=NOT-RUN")

        for target in ["resource-limit", "iteration-limit", "input-type", "reject:", "reject:a\u0000b"]:
            verify("Invalid recover code " + repr(target), manifest(["recover", one, target, zero], success),
                   2, "STRUCTURE=FAIL", "TYPES=NOT-RUN")
        verify("Malformed iterate", manifest(["iterate", "i", one], success), 2,
               "STRUCTURE=FAIL wrong operand count")
        verify("No arbitrary contract error strings", manifest(one, [{"input": 0, "error": "bad-code"}]),
               2, "STRUCTURE=FAIL invalid expected error")
        verify("Type-correct wrong body is rejected by owner examples",
               manifest(loop(zero, data, until_input, ["add", i, integer(3)]), success),
               2, "PROVED iterate-bound", "SCENARIOS=FAIL", "expected=2 actual=3")
        verify("Exact domain recovery leaves a resource refusal visible",
               manifest(["recover", explicit_bound, "overflow", integer(20)],
                        [{"input": 2, "error": "iteration-limit"}]),
               0, 'code="iteration-limit" expected=yes', "SCENARIOS=PASS")
        verify("Handled divide-by-zero and lazy fallback",
               manifest(["recover", ["quot", integer(6), data], "divide-by-zero", integer(23)],
                        [{"input": 0, "expect": 23}, {"input": -2, "expect": -3}]),
               0, "OUTCOMES execution-errors=0 resource-limits=0", "SCENARIOS=PASS")
        verify("Unmatched error remains a domain failure",
               manifest(["recover", ["rem", integer(6), zero], "overflow", zero], success), 2,
               'EXECUTION_ERROR case="trial" step=1 event="calc" code="divide-by-zero" expected=no',
               "SCENARIOS=FAIL")
        verify("Unexecuted nested loop in unused function is still checked",
               {**manifest(bounded, success), "functions": {
                   "unused": {"params": [], "returns": "Int",
                              "body": loop(zero, zero, boolean(False), ["var", "typo"])}}},
               2, "TYPES=FAIL unbound variable typo", "SCENARIOS=NOT-RUN")
        verify("Global budget wins before a huge local bound",
               manifest(loop(zero, integer(9223372036854775807), boolean(True), i),
                        [{"input": 0, "error": "resource-limit"}]), 0,
               'RESOURCE_LIMIT case="trial" step=1 event="calc" code="resource-limit" expected=yes',
               "SCENARIOS=PASS")
    print(f"Passed {checked} V2.2 validation checks.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("exe", type=Path)
    main(parser.parse_args().exe.resolve())
