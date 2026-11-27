"""Admission of an already verified W2 handoff. W3 never opens HEAD or a package."""
from w1.wire import HASH, OPS
from w2.artifact import SemanticResult
from w2.validator import validate_sir

from .wire import Problem, bounded_tree, same, snapshot


def admit(source, expected_sir_hash, budget):
    if isinstance(source, SemanticResult):
        # This capability crosses an in-process trust boundary with the caller.
        pinned = source.sir_hash if expected_sir_hash is None else expected_sir_hash
        sir = source.model()
        same(sir.get("revision"), source.revision, "W2 handle revision", "/revision", "SnapshotMismatch")
        same(sir.get("root"), source.root, "W2 handle snapshot", "/root", "SnapshotMismatch")
        same(sir.get("sirHash"), source.sir_hash, "W2 handle payload", "/sirHash", "SnapshotMismatch")
    else:
        sir = snapshot(source, budget) if isinstance(source, dict) else source
        pinned = expected_sir_hash
    if not isinstance(sir, dict):
        raise Problem("InvalidEvidence", "verified W2 semantic input required", "/sirHash")
    bounded_tree(sir, budget)
    # A new required opcode has no translation, even when the artifact has a checksum.
    for block_fn in sir.get("functions", []):
        for block in block_fn["blocks"]:
            for node in [*block["operations"], block["terminator"]]:
                rule = OPS.get(node["op"])
                if rule is None or node["version"] != rule["version"]:
                    raise Problem("UnknownRequiredOp", "no W3 rule for this required opcode/version",
                                  "/functions/" + "/".join(block_fn["id"]) + "/" + node["id"],
                                  actual=[node["op"], node["version"]])
    verdict = validate_sir(sir, None, budget=budget)
    diag = verdict.get("diagnostic", {})
    if (verdict["status"], diag.get("code")) != ("Unknown", "InvalidEvidence"):
        raise Problem(diag.get("code", "InvalidSIR"), diag.get("rule", "invalid W2 input"),
                      diag.get("field"), diag.get("expected"), diag.get("actual"))
    if pinned is None:
        raise Problem("InvalidEvidence", "expected digest of a previously accepted W2 result required", "/sirHash")
    if not isinstance(pinned, str) or not HASH.fullmatch(pinned):
        raise Problem("SnapshotMismatch", "malformed external SIRHash", "/sirHash", actual=pinned)
    same(sir["sirHash"], pinned, "source must match independently selected W2 result", "/sirHash", "SnapshotMismatch")
    projects = [p for p in sir["projects"] if p["input"]["id"] == sir["project"]]
    if len(projects) != 1:
        raise Problem("SnapshotMismatch", "exactly one root project in the source closure", "/projects")
    same([projects[0]["revision"], projects[0]["root"]], [sir["revision"], sir["root"]],
         "revision and snapshot of the selected source project", "/projects", "SnapshotMismatch")
    return sir
