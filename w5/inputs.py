"""Capture the chosen input once. All subsequent stages consume immutable handoffs."""
from pathlib import Path

from w1 import frontend
from w1.wire import Where, cj1, decode
from .support import bounded, check, sha


def open_project(project, scratch, revision=None, store=None):
    path=Path(project)
    if path.is_dir() or path.name=="HEAD":
        return frontend.load(path,revision=revision,store=store)
    raw=bounded(path)
    obj=decode(raw,Where())
    check(isinstance(obj,dict),"InvalidManifest","canonical package or store descriptor required","open")
    if obj.get("format")=="AURA.Store/1":
        captured=scratch/"selected.head"
        captured.write_bytes(raw)
        return frontend.load(captured,revision=revision,store=store or path.parent)
    # Selecting a portable file selects these exact bytes. A caller may additionally pin its revision.
    chosen=revision or obj.get("revisionID")
    captured=scratch/"selected.cj1"
    captured.write_bytes(raw)
    return frontend.load(captured,revision=chosen,manifest_hash=sha(raw),store=store or path.parent)


def restore(packages, revision, folder):
    """Recreate the content-addressed closure for a fresh independent W1 admission."""
    objects=folder/"objects"
    objects.mkdir()
    def put(domain, value):
        digest=cj1.digest(domain,value)
        (objects/(digest[7:]+".cj1")).write_bytes(cj1.encode(value))
    root=None
    for p in packages:
        put("revision",p["revision"])
        put("root",p["snapshot"])
        put("record",{"kind":"project","value":p["project"]})
        for module in p["modules"]:
            put("record",{"kind":"module","owner":p["project"]["id"],"value":module})
        if p["revisionID"]==revision:
            root=folder/"source.cj1"
            root.write_bytes(cj1.encode(p))
    check(root is not None,"ProvenanceMismatch","primary revision missing from source closure")
    return root
