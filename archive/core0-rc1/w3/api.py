"""Public W3 bootstrap operations. No source package or frontend is required."""
from w1.wire import Where, bound_tokens, cj1

from .source import admit
from .validation import INPUT_ERRORS, as_problem, check_artifact
from .wire import DEFAULT_BUDGET, FORMAT, LOWERING, MAX_BYTES, OperationalResult, Problem, oir_hash, same, snapshot


def build(source, *, expected_sir_hash=None, budget=DEFAULT_BUDGET):
    """Build from a live W2 result or detached SIR plus its previously accepted digest."""
    from .calls import decorate_calls, summarize
    from .graph import build_function
    from .dependencies import decorate
    from .lowering import SEMANTIC_FIELDS

    try:
        sir = admit(source, expected_sir_hash, budget)
        summaries = summarize(sir["functions"], operational=False, budget=budget)
        functions = []
        size = 0
        for sf in sir["functions"]:
            fn = build_function(sf, sir, budget)
            decorate_calls(fn, summaries)
            decorate(fn, sf, budget)
            size += len(cj1.wire(fn))
            if size > MAX_BYTES:
                raise Problem("ResourceLimit", "operational functions exceed output budget")
            functions.append(fn)
        image = {k: sir[k] for k in SEMANTIC_FIELDS}
        image.update(format=FORMAT, lowering=LOWERING, functions=functions)
        image["oirHash"] = oir_hash(image)
        check_artifact(image, sir, budget)
        raw = cj1.wire(image)
        bound_tokens(raw, Where(revision=sir["revision"]))
        return OperationalResult(sir["revision"], sir["root"], sir["sirHash"], image["oirHash"], raw)
    except Problem:
        raise
    except INPUT_ERRORS as exc:
        raise as_problem(exc) from exc


def validate(oir, sir=None, *, expected_sir_hash=None, budget=DEFAULT_BUDGET):
    """Validate a submitted graph, with an explicit Unknown for missing trust evidence."""
    try:
        image = oir.model() if isinstance(oir, OperationalResult) else snapshot(oir, budget)
        if expected_sir_hash is not None and isinstance(image, dict):
            same(image.get("sirHash"), expected_sir_hash, "artifact names the selected semantic input",
                 "/sirHash", "SnapshotMismatch")
        try:
            source = None if sir is None else admit(sir, expected_sir_hash, budget)
        except Problem as exc:
            if exc.code != "InvalidEvidence":
                raise
            # Without an independent pin, internal defects can still be refuted.
            source = None
        return check_artifact(image, source, budget)
    except INPUT_ERRORS as exc:
        return as_problem(exc).report()


def verify_lowering(sir, oir, *, expected_sir_hash=None, budget=DEFAULT_BUDGET):
    """Run all operational and source-relative obligations on the supplied artifact."""
    return validate(oir, sir, expected_sir_hash=expected_sir_hash, budget=budget)
