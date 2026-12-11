"""Use the admitted Core1 definition index at the registration point of one local module."""
import json

from core1_profile import ProfileError
from frontend import Diagnostic
from publication import canonical, digest
from sh2_observations import _registered
from structured_semantic import Analysis


MODULE = "map.cj1"
RECEIPT = "sh3-index.json"
DEFINITIONS = "sh3-definitions.json"
FORMAT = "AURA.SH3.IndexReceipt/1"


def occupied_names(analysis):
    # Built-ins have no source ordinals. User-defined entries retain their actual insertion order.
    from sh3_wire import MAX_ENTRIES
    check(len(analysis.types) + len(analysis.decls) + len(analysis.funcs) <= MAX_ENTRIES,
          "SH3WireBudget", "entry capacity")
    return {"types": [*sorted(analysis.types), *analysis.decls], "functions": list(analysis.funcs)}


def module_input(analysis, selected):
    """Local validation results are deferred. Only the participant resolves name conflicts."""
    from frontend import array
    from sh3_wire import MAX_ENTRIES

    slots = []
    declarations = []
    count = sum(len(selected[k]) if isinstance(selected[k], list) else 1 for k in ("types","functions"))
    if count + len(analysis.types) + len(analysis.decls) + len(analysis.funcs) > MAX_ENTRIES:
        raise Diagnostic("SH3WireBudget", "entry capacity", "sh3-wire", None)
    for kind, field in (("type","types"), ("function","functions")):
        try:
            definitions = array(selected[field])
        except Diagnostic as exc:
            declarations.append({"kind":kind, "key":None, "phase":"shape"})
            slots.append((None, exc.with_traceback(None)))
            continue
        for definition in definitions:
            key = None
            phase = "shape"
            error = None
            try:
                key = analysis.declaration_name(kind, definition)
                phase = "content"
                analysis.declaration_content(kind, definition)
                phase = "ok"
            except Diagnostic as exc:
                error = exc.with_traceback(None)
            declarations.append({"kind":kind, "key":key, "phase":phase})
            slots.append((definition, error))
    return declarations, slots


def check(condition, code, detail):
    if not condition:
        raise Diagnostic(code, detail, "sh3-wire", None)


def check_row(row, ordinal, descriptor, mid):
    check(type(row["ordinal"]) is int and type(row["ref"]) is int
          and row["ordinal"] == ordinal and row["ref"] == ordinal, "SH3WireReference", ordinal)
    check(row["kind"] == descriptor["kind"] and row["key"] == descriptor["key"]
          and row["qualified"] == mid + "." + row["key"] and descriptor["phase"] == "ok",
          "SH3WireReference", ordinal)


def consume(analysis, selected, mid, inputs, slots, reply):
    """Install exactly the accepted prefix, referencing the original parsed declaration objects."""
    rows = reply["declarations"]
    check(len(rows) <= len(slots), "SH3WireReference", "accepted prefix length")
    for i, row in enumerate(rows):
        check_row(row, i, inputs[i], mid)
        key = row["key"]
        definition = slots[row["ref"]][0]
        if row["kind"] == "type":
            # A corrupt receipt must not overwrite an existing binding when installed.
            check(key not in analysis.types and key not in analysis.decls, "SH3WireReference", "occupied type slot")
            analysis.decls[key] = definition
            analysis.type_origins[key] = row["qualified"]
        else:
            check(key not in analysis.funcs, "SH3WireReference", "occupied function slot")
            owner, _ = row["qualified"].split(".")
            analysis.funcs[key] = (owner, definition)
    actual = consumer_rows(analysis, selected)
    check(actual == rows, "SH3ConsumerOrder", mid)
    at = reply["at"]
    if reply["status"] == "Accepted":
        check(at is None and len(rows) == len(slots), "SH3WireOrder", mid)
        return actual, None
    check(type(at) is int and at == len(rows) and at < len(slots), "SH3WireReference", "first refusal")
    fault = inputs[at]
    key = fault["key"]
    phase = fault["phase"]
    # Verify only the native terminal claim against the live slot after its prefix was installed.
    # A content failure and a duplicate can have identical ordinals and wire length.
    if phase != "shape":
        if fault["kind"] == "type":
            occupied = key in analysis.decls or key in analysis.types
        else:
            occupied = key in analysis.funcs
        check(occupied == (reply["status"] == "DuplicateDefinition"), "SH3WireReference", "refusal slot")
        if reply["status"] == "DuplicateDefinition":
            return actual, Diagnostic("DuplicateDefinition", key, "semantic", "frontend")
    check(phase in ("shape","content") and phase.capitalize() == reply["status"]
          and slots[at][1] is not None, "SH3WireReference", at)
    return actual, slots[at][1]


def consumer_rows(analysis, selected):
    """Read consumer insertion order and recover source references from the live objects."""
    refs = {}
    offset = 0
    for field in ("types","functions"):
        definitions = selected.get(field)
        if isinstance(definitions, list):
            for i, definition in enumerate(definitions):
                refs[id(definition)] = offset + i
            offset += len(definitions)
        else:
            offset += 1
    rows = _registered(analysis, selected)
    type_keys = [row["key"] for row in rows if row["kind"] == "type"]
    seen = set(type_keys)
    check([k for k in analysis.type_origins if k in seen] == type_keys, "SH3ConsumerOrder", "type_origins")
    for row in rows:
        key = row["key"]
        definition = analysis.decls[key] if row["kind"] == "type" else analysis.funcs[key][1]
        row["ref"] = refs[id(definition)]
    return rows


def observation(mid, actual, error):
    result = {"module":mid, "declarations":actual, "status":"Accepted", "diagnostics":[]}
    if error is not None:
        from sh2_observations import rejected
        result.update(rejected(error))
    return result


class ModuleIndex:
    module_name = MODULE
    receipt_file = RECEIPT
    manifest_key = "sh3Index"
    diagnostic_prefix = "SH3"

    def __init__(self, path):
        self.path = path
        self.raw = None
        self.index = None
        self.receipt = None
        self.invocation = "not-started"

    def capture(self, filename, index, raw):
        if filename == MODULE:
            self.raw = raw
            self.index = index

    def started(self):
        self.invocation = "started"

    def analyze(self, model, image):
        from flow_wire import FlowPolicy
        from sh3_admission import admitted_component
        from sh3_wire import exchange
        if self.raw is None:
            raise Diagnostic("SH3ModuleMissing", MODULE, "frontend", "profile")
        selected = model["modules"][self.index]

        def register(analysis, module, mid):
            with admitted_component(self.path) as (fd, authority):
                inputs, slots = module_input(analysis, module)
                context = occupied_names(analysis)
                reply = exchange(fd, mid, context, inputs, on_started=self.started)
            self.invocation = "returned"
            actual, error = consume(analysis, module, mid, inputs, slots, reply)
            result = observation(mid, actual, error)
            try:
                model_hash = digest(canonical(module))
            except (UnicodeError, RecursionError):
                model_hash = None
            self.receipt = {"format":FORMAT, "module":mid, "moduleIndex":self.index, "document":MODULE,
                            "authority":authority, "rawHash":digest(self.raw), "modelHash":model_hash,
                            "context":context, "inputHash":reply["inputHash"], "reply":reply,
                            "result":result, "resultHash":digest(canonical(result))}
            if error is not None:
                raise error

        try:
            return Analysis(model, FlowPolicy(image), selected=selected, register=register).run()
        except (Diagnostic, ProfileError) as exc:
            if self.receipt is not None:
                exc.context = {**getattr(exc, "context", {}), "sh3":self.receipt}
            raise


def verify_receipt(control, artifacts, manifest, resolved, native, *, replay):
    """Validate public material. Full external Verify also reproduces the ordinary index in isolation."""
    from consistency_inputs import ensure
    from sh3_admission import trusted_authority
    from sh3_wire import INTERFACE, MAX_ENTRIES, encode_request, encode_response
    fail = "SH3IndexIdentity"
    project = json.loads(artifacts["input-project.cj1"].read_bytes())
    indices = [i for i, row in enumerate(project["modules"]) if row == {"source":MODULE}]
    ensure(type(control["moduleIndex"]) is int and indices == [control["moduleIndex"]], fail, MODULE)
    index = indices[0]
    raw = artifacts[f"input-module-{index}.cj1"].read_bytes()
    selected = resolved["modules"][index]
    mid = selected["id"]
    owner = trusted_authority()
    ensure(control["format"] == FORMAT and canonical(control["authority"]) == canonical(owner)
           and manifest["sh3Index"] == owner["admissionID"] and control["document"] == MODULE
           and control["rawHash"] == digest(raw) and control["modelHash"] == digest(canonical(selected))
           and control["module"] == mid, fail, MODULE)
    reply = control["reply"]
    result = control["result"]
    count = len(selected["types"]) + len(selected["functions"])
    context = control["context"]
    ensure(count + len(context["types"]) + len(context["functions"]) <= MAX_ENTRIES, fail, "entry capacity")
    inputs = [{"kind":kind, "key":d["id"], "phase":"ok"}
              for kind, field in (("type","types"), ("function","functions")) for d in selected[field]]
    ensure(reply["status"] == "Accepted" and reply["at"] is None and reply["interface"] == INTERFACE
           and len(reply["declarations"]) == len(inputs), fail, "index reply")
    for i, row in enumerate(reply["declarations"]):
        expected = {"kind":inputs[i]["kind"], "key":inputs[i]["key"], "qualified":mid+"."+inputs[i]["key"],
                    "ref":i, "ordinal":i}
        ensure(type(row["ordinal"]) is int and type(row["ref"]) is int and row == expected,
               fail, "index reference", expected, row)
    ensure(control["inputHash"] == reply["inputHash"] == digest(encode_request(mid,context,inputs))
           and reply["outputHash"] == digest(encode_response(mid,reply)), fail, "wire identity")
    expected_result = canonical(observation(mid,reply["declarations"],None))
    ensure(canonical(result) == expected_result and control["resultHash"] == digest(expected_result)
           and artifacts[DEFINITIONS].read_bytes() == expected_result, fail, "published definitions")
    if replay:
        from flow_wire import FlowPolicy
        def historical(analysis, module, module_id):
            ensure(occupied_names(analysis) == control["context"], fail, "incoming namespace")
            analysis.legacy_registration(module, module_id)
            ensure(consumer_rows(analysis,module) == result["declarations"], fail, "historical insertion order")
        return Analysis(resolved, FlowPolicy(native), selected=selected, register=historical).run()
