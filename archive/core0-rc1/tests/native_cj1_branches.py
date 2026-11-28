"""Observe the parser's distinct failure edges with the frozen W7 source oracle."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from w7 import oracle

SOURCE = ROOT / "native/cj1/uint-token.cj1"
PARSER = ("cj1UIntToken", "token", "parse")


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def observe_token(package, token):
    # Replace the hosted caller's literals in memory. Keep the selected parser byte-for-byte.
    fixture = deepcopy(package)
    app = next(module for module in fixture["modules"] if module["id"] == "app")
    run = next(definition for definition in app["definitions"] if definition["id"] == "run")
    entry = next(block for block in run["body"]["blocks"] if block["id"] == "entry")
    nodes = {node["id"]: node for node in entry["operations"]}
    nodes["input"]["args"][1] = [{"u8": b} for b in token.encode("ascii").ljust(10, b"\0")]
    nodes["answer"]["args"][2][1] = {"u8": len(token)}
    visited = []
    results = []

    class RecordingWorld(oracle.World):
        def step(self, where, op):
            site = super().step(where, op)
            if tuple(where[:3]) == PARSER:
                visited.append(site["node"])
            return site

        def enter(self, key, signature, args, go, ports):
            result = super().enter(key, signature, args, go, ports)
            if key == PARSER:
                results.append(oracle.raw(result))
            return result

    with patch.object(oracle, "World", RecordingWorld):
        observation = oracle.observe(fixture)
    if len(results) != 1:
        raise AssertionError((token, "expected one call to the published parser", results))
    return results[0], visited, observation["firstFailure"]


def check():
    raw = SOURCE.read_bytes()
    package = json.loads(raw)
    module = next(module for module in package["modules"] if module["id"] == PARSER[1])
    parser = next(definition for definition in module["definitions"] if definition["id"] == PARSER[2])
    cases = [
        # Token, value (None means IntegerRange), decimal multiplications/additions, decisive suffix.
        ("1x", None, (1, 1), ["upperBound", "lexicalFailure", "error", "returnError"]),
        ("1x7", None, (1, 1), ["upperBound", "lexicalFailure", "error", "returnError"]),
        ("1/", None, (1, 1), ["decimalDigit", "lowerBound", "lexicalFailure", "error", "returnError"]),
        ("5000000000", None, (10, 9), ["product10", "checkProduct", "productFailure", "error", "returnError"]),
        ("4294967296", None, (10, 10), ["accumulated", "checkSum", "sumFailure", "error", "returnError"]),
        ("4294967295", 4294967295, (10, 10), ["finished", "testLength", "ok", "returnValue"]),
    ]
    rows = []
    for token, value, counts, suffix in cases:
        result, visited, failure = observe_token(package, token)
        expected = {"tag": int(value is None), "value": value or 0}
        actual_counts = (visited.count("product10"), visited.count("accumulated"))
        tail = visited[-len(suffix):]
        if (result, actual_counts, tail) != (expected, counts, suffix):
            raise AssertionError((token, result, actual_counts, tail))
        rows.append({"token": token, "result": result, "decimalMultiplies": actual_counts[0],
                     "decimalAdds": actual_counts[1], "visitedSuffix": tail, "firstFailure": failure})
    return {"status": "Accepted", "scope": "W7 source-level control flow on published token.parse",
            "sourceHash": digest(raw), "revision": package["revisionID"],
            "parserHash": digest(json.dumps(parser, sort_keys=True, separators=(",", ":")).encode("ascii")),
            "cases": rows}


if __name__ == "__main__":
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("--output", type=Path)
    output = arguments.parse_args().output
    report = json.dumps(check(), indent=2) + "\n"
    if output is None:
        print(report, end="")
    else:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(report.encode("utf-8"))
