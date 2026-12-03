"""Read the requested language profile before the native Core1 semantic pass."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "manifests/core1-profile.json"
# Core0's CJ1/1 envelope must reach the archived reader with its original budget.
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
CORE1_DOCUMENT_BYTES = 1024 * 1024


class ProfileError(ValueError):
    def __init__(self, code, message, stage="profile"):
        super().__init__(message)
        self.code = code
        self.stage = stage
        self.last_accepted = None


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ProfileError("DuplicateKey", f"duplicate CJ1 key {key!r}", "frontend")
        obj[key] = value
    return obj


def _unsigned(token):
    if token.startswith("-") or len(token) > 10 or int(token) > 0xffffffff:
        raise ProfileError("IntegerRange", "CJ1 integers must be unsigned 32-bit values", "frontend")
    return int(token)


def _target_integer(token):
    if token.startswith("-") or len(token)>20 or int(token)>0xffffffffffffffff:
        raise ProfileError("IntegerRange","target integer exceeds U64","frontend")
    return int(token)


def _non_integer(_):
    raise ProfileError("IntegerRange", "CJ1 accepts integer numbers only", "frontend")


def _encoded(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _metadata(path):
    try:
        return json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise ProfileError("CatalogUnavailable", f"cannot load {path.name}") from exc


def uses_generics(model):
    return {"id": "generics", "version": 1} in model["project"]["requires"]


def uses_slices(model):
    return {"id": "slices", "version": 1} in model["project"]["requires"]


def uses_allocation(model):
    return {"id": "allocation", "version": 1} in model["project"]["requires"]


def uses_tasks(model):
    return {"id": "tasks", "version": 1} in model["project"]["requires"]


def uses_system(model):
    return {"id":"unsafe","version":1} in model["project"]["requires"]


def uses_flow(model):
    return {"id":"data-flow","version":1} in model["project"]["requires"]


def generics_budget():
    return _metadata(PROFILE)["extensions"]["generics"]["budget"]


def load_profile(model):
    if not isinstance(model, dict) or not isinstance(model.get("project"), dict):
        raise ProfileError("UnknownProfile", "missing project profile")
    project = model["project"]
    name = project.get("profile")
    if name == "Core0":
        if set(model) != {"modules", "project", "revision", "revisionID", "snapshot"}:
            raise ProfileError("IncompatibleProfile", "expected a Core0 revision envelope")
        return name
    if name != "Core1":
        raise ProfileError("UnknownProfile", "unknown or missing project.profile")
    profile = _metadata(PROFILE)
    if model.get("format") != profile["format"] or type(project.get("profileVersion")) is not int or project["profileVersion"] != profile["profileVersion"]:
        raise ProfileError("UnsupportedProfileVersion", "unsupported Core1 format or profile version")
    if project.get("abi") != profile["abi"]:
        raise ProfileError("IncompatibleABI", "the requested Core1 ABI is unavailable")
    required = project.get("requires")
    if not isinstance(required, list):
        raise ProfileError("MissingCapability", "project.requires must list the required capabilities")
    seen = set()
    for item in required:
        if not isinstance(item, dict) or set(item) != {"id","version"} or not isinstance(item["id"], str):
            raise ProfileError("UnknownCapability", "malformed required capability")
        key = item["id"]
        if key not in profile["capabilities"] or type(item["version"]) is not int or item["version"] != profile["capabilities"][key]:
            raise ProfileError("UnknownCapability", f"unavailable required capability {key!r}")
        if key in seen:
            raise ProfileError("DuplicateCapability", f"duplicate capability {key!r}")
        seen.add(key)
    if "closed-sums" not in seen:
        raise ProfileError("MissingCapability", "this Core1 profile requires closed-sums/1")
    if "scalable-allocation" in seen and "data-flow" in seen:
        raise ProfileError("IncompatibleProfile","the allocation/1 pool ABI requires the allocation driver")
    expected_catalogs = dict(profile["catalogs"])
    for capability in sorted(seen):
        extension = profile.get("extensions", {}).get(capability, {})
        for dependency in extension.get("requires", []):
            if dependency not in seen:
                raise ProfileError("MissingCapability", f"{capability} requires {dependency}/1")
        expected_catalogs.update(extension.get("catalogs", {}))
    requested = project.get("catalogs")
    if not isinstance(requested, dict) or requested.keys() != expected_catalogs.keys():
        raise ProfileError("CatalogVersionMismatch", "project must pin exactly the catalogs of its requested capabilities")
    for key, expected in expected_catalogs.items():
        actual = _metadata(ROOT/"catalog"/(key+".json"))
        if (type(requested[key]) is not int or requested[key] != expected or not isinstance(actual, dict)
                or actual.get("id") != key or type(actual.get("version")) is not int or actual["version"] != expected):
            raise ProfileError("CatalogVersionMismatch", f"unavailable {key} catalog version")
    fields = {"id", "entry", "profile", "profileVersion", "abi", "requires", "catalogs"}
    if "unsafe" in seen and "system" in project:
        fields.add("system")
    if set(model) != {"format", "project", "modules"} or set(project) != fields:
        raise ProfileError("InvalidCore1CJ1", "unexpected or missing fields in the Core1 project envelope", "frontend")
    return name


def read_project(path):
    model, profile, _ = read_project_with_size(path)
    return model, profile


def read_project_with_size(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_DOCUMENT_BYTES + 1)
        if len(raw) > MAX_DOCUMENT_BYTES:
            raise ProfileError("ResourceLimit", "project document exceeds the reader budget", "frontend")
        text = raw.decode("utf-8")
        envelope = json.loads(text, object_pairs_hook=_unique)
        if (isinstance(envelope, dict) and isinstance(envelope.get("project"), dict)
                and envelope["project"].get("profile") == "Core0"):
            return envelope, load_profile(envelope), len(raw)
        if len(raw) > CORE1_DOCUMENT_BYTES:
            raise ProfileError("ResourceLimit", "Core1 document exceeds the reader budget", "frontend")
        project = envelope.get("project") if isinstance(envelope,dict) else None
        requested = project.get("requires") if isinstance(project,dict) else None
        wide = isinstance(requested,list) and any(isinstance(cap,dict) and cap.get("id")=="target-sizes"
                                                  for cap in requested)
        if wide:
            load_profile(envelope)
        model = json.loads(text, object_pairs_hook=_unique, parse_int=_target_integer if wide else _unsigned,
                           parse_float=_non_integer, parse_constant=_non_integer)
        # Also reject isolated surrogate code points for documents in editable JSON.
        _encoded(model)
    except ProfileError:
        raise
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise ProfileError("InvalidCJ1", "cannot read UTF-8 CJ1 project", "frontend") from exc
    return model, load_profile(model), len(raw)
