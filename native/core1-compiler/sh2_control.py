"""Optional SH2 observation at the local-module boundary. Frontend owns admission."""
import json
import os

from core1_profile import ProfileError
from frontend import Diagnostic
from publication import canonical, digest


MODULE = "map.cj1"
RECEIPT = "sh2-module.json"


class DeclarationSnapshot:
    """Local handles for this observation only. The token never crosses the wire."""
    def __init__(self):
        self.owner = object()
        self.rows = []

    def append(self, row):
        if self.owner is None or row["ordinal"] != len(self.rows):
            raise Diagnostic("SH2DeclarationOrdinal", row.get("ordinal"), "sh2-boundary", None)
        handle = (self.owner, len(self.rows))
        self.rows.append(row)
        return handle

    def lookup(self, handle):
        owner, ordinal = handle
        if owner is None or owner is not self.owner or not 0 <= ordinal < len(self.rows):
            raise Diagnostic("SH2StaleReference", ordinal, "sh2-boundary", None)
        return self.rows[ordinal]

    def close(self):
        self.owner = None
        self.rows.clear()


def configured_path():
    return os.environ.get("AURA_SH2_COMPONENT")


def configured_identity():
    if configured_path() is None:
        return None
    from sh2_admission import trusted_authority
    return trusted_authority()["admissionID"]


def profile(model):
    p = model["project"]
    return {key: p[key] for key in ("profile", "profileVersion", "requires", "abi")}


class ModuleControl:
    module_name = MODULE
    receipt_file = RECEIPT
    manifest_key = "sh2Control"
    diagnostic_prefix = "SH2"

    def __init__(self, path):
        self.path = path
        self.raw = None
        self.index = None
        self.receipt = None
        self.invocation = "not-started"

    def started(self):
        self.invocation = "started"

    def capture(self, filename, index, raw):
        if filename == MODULE:
            self.raw = raw
            self.index = index

    def analyze(self, model, image):
        from flow_wire import FlowPolicy
        from sh2_admission import admitted_component
        from sh2_observations import observe_analysis
        from sh2_wire import exchange
        if self.raw is None:
            raise Diagnostic("SH2ModuleMissing", MODULE, "frontend", "profile")
        selected = model["modules"][self.index]
        with admitted_component(self.path) as (fd, authority):
            def observe(result):
                try:
                    model_hash = digest(canonical(selected))
                except (UnicodeError, RecursionError):
                    model_hash = None
                view = DeclarationSnapshot()
                try:
                    handles = [view.append(row) for row in result["declarations"]]
                    wire = exchange(fd, self.raw, document=MODULE, profile=profile(model), observation=result,
                                    on_started=self.started)
                    self.invocation = "returned"
                    for handle, row in zip(handles, wire["observation"]["declarations"], strict=True):
                        if view.lookup(handle) != row:
                            raise Diagnostic("SH2DeclarationMismatch", row["ordinal"], "sh2-boundary", None)
                finally:
                    view.close()
                self.receipt = {"format": "AURA.SH2.ModuleObservation/1", "authority": authority,
                                "moduleIndex": self.index, "modelHash": model_hash, "wire": wire}
            try:
                return observe_analysis(model, FlowPolicy(image), selected, observe)
            except (Diagnostic, ProfileError) as exc:
                if self.receipt is not None:
                    exc.context = {**getattr(exc, "context", {}), "sh2": self.receipt}
                raise


def verify_receipt(control, artifacts, manifest, resolved, native, *, replay):
    """Verify a stored receipt against owner policy and the exact sealed module input."""
    from consistency_inputs import ensure
    from sh2_admission import trusted_authority
    from sh2_wire import expected_receipt
    source = json.loads(artifacts["input-project.cj1"].read_bytes())
    indices = [i for i, row in enumerate(source["modules"]) if row == {"source": MODULE}]
    ensure(indices == [control.get("moduleIndex")], "SH2ControlIdentity", MODULE)
    index = indices[0]
    raw = artifacts[f"input-module-{index}.cj1"].read_bytes()
    selected = resolved["modules"][index]
    authority = trusted_authority()
    ensure(control["format"] == "AURA.SH2.ModuleObservation/1" and control["authority"] == authority
           and manifest["sh2Control"] == authority["admissionID"]
           and control["modelHash"] == digest(canonical(selected)), "SH2ControlIdentity", MODULE)
    def compare(observation):
        expected = expected_receipt(raw, document=MODULE, profile=profile(resolved), observation=observation)
        ensure(observation["status"] == "Accepted" and control["wire"] == expected, "SH2ControlIdentity", MODULE)
    if replay:
        from flow_wire import FlowPolicy
        from sh2_observations import observe_analysis
        return observe_analysis(resolved, FlowPolicy(native), selected, compare)
    compare(control["wire"]["observation"])
