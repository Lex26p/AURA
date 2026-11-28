"""Run the unchanged W1 reference on the same captured bytes as the native route."""
from pathlib import Path
from tempfile import TemporaryDirectory

from w1.frontend import resolve
from w1.input import select
from w1.wire import Failure, HASH, Where, cj1, decode


def reference(selected, stats=None):
    raw = selected.raw
    revision = selected.revision
    if raw is None:
        # SQLite has already selected this receipt. W1 consumes the equivalent W0 descriptor.
        raw = cj1.wire({"format":"AURA.Store/1","revision":revision,"root":selected.root,
                        "generation":selected.generation})
    elif revision is None:
        value = decode(raw, Where())
        if isinstance(value, dict):
            revision = value.get("revisionID")

    with TemporaryDirectory(prefix="aura-reference-") as scratch:
        root = Path(scratch)
        selector = root / "selection.cj1"
        selector.write_bytes(raw)
        objects = root / "objects"
        objects.mkdir()
        pin = select(selector, revision=revision, store=root)
        while True:
            try:
                result = resolve(pin)
                break
            except Failure as exc:
                item = exc.item
                if (item["code"],item["rule"]) != ("MissingObject","pinned object must be readable"):
                    raise
                # W1 chooses every address and validates every fetched byte in normal closure order.
                # Only its private staging directory can cause an on-demand object read.
                path = Path(item["expected"])
                key = "sha256:" + path.stem
                if path.parent != objects or path.suffix != ".cj1" or not HASH.fullmatch(key) or path.exists():
                    raise
                origin = Where(item["revision"],item["module"],item["definition"],item["node"],
                               item["field"] or "",tuple(item["route"]))
                path.write_bytes(selected.get(key, origin))
        if selected.project is not None and selected.project != result.project:
            raise Failure("InvalidSnapshot","pin",Where(revision),"pinned root and owner",
                          selected.project,result.project)
        if stats is not None:
            if pin.package_bytes is not None:
                selected_bytes = pin.package_bytes
            else:
                primary = next(p for p in result.model()["packages"] if p["revisionID"]==pin.revision)
                selected_bytes = cj1.wire(primary)
            stats["selectedSourceHash"] = cj1.sha(selected_bytes)
        return result
