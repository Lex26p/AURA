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
    # Select by object identity but take order only from the actual consumer tables.
    # Two distinct accepted or rejected declarations can have identical JSON values.
    def members(field):
        items = selected.get(field)
        return {id(item) for item in items} if isinstance(items,list) else set()
    types = members("types")
    for key, definition in getattr(analysis,"decls",{}).items():
        if id(definition) in types:
            rows.append({"kind":"type", "key":key, "qualified":analysis.type_origins[key], "ordinal":len(rows)})
    functions = members("functions")
    for key, (owner, definition) in getattr(analysis,"funcs",{}).items():
        if id(definition) in functions:
            rows.append({"kind":"function", "key":key, "qualified":owner+"."+key, "ordinal":len(rows)})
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
