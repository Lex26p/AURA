"""Export the legacy front end's actual registration result for one selected module."""
from core1_profile import ProfileError
from frontend import Diagnostic
from structured_semantic import Analysis


def rejected(exc):
    from cli import diagnostic_record
    return {"status": "Rejected", "lastAccepted": exc.last_accepted, "diagnostics": [diagnostic_record(exc)]}


def _registered(analysis, selected):
    rows = []
    if not isinstance(selected, dict):
        return rows
    # Dictionary insertion order is the existing registration order within each table.
    # Match the actual declaration object: two modules with the same id can be rejected.
    for kind, declarations in (("type", selected.get("types")), ("function", selected.get("functions"))):
        if not isinstance(declarations, list):
            continue
        for definition in declarations:
            if not isinstance(definition, dict):
                continue
            key = definition.get("id")
            if not isinstance(key, str):
                continue
            if kind == "type":
                if getattr(analysis, "decls", {}).get(key) is not definition:
                    continue
                origin = analysis.type_origins[key]
            else:
                record = getattr(analysis, "funcs", {}).get(key)
                if record is None or record[1] is not definition:
                    continue
                origin = record[0] + "." + key
            rows.append({"kind": kind, "key": key, "qualified": origin, "ordinal": len(rows)})
    return rows


def observe_analysis(model, policy, selected_module, on_observation):
    """Run the ordinary analysis once. Preserve its partial tables and original first failure."""
    # Construction can fail after installing several definitions. Keep the instance so the
    # diagnostic and the prefix of successfully registered declarations can travel together.
    analysis = Analysis.__new__(Analysis)
    try:
        Analysis.__init__(analysis, model, policy)
        plan = analysis.run()
    except (Diagnostic, ProfileError) as exc:
        on_observation({**rejected(exc), "module": selected_module.get("id") if isinstance(selected_module, dict) else None,
                        "declarations": _registered(analysis, selected_module)})
        raise
    on_observation({"status": "Accepted", "module": selected_module["id"], "diagnostics": [],
                    "declarations": _registered(analysis, selected_module)})
    return plan
