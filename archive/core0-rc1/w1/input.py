"""Capture the selector once. All subsequent lookups use immutable content addresses."""
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .wire import (HASH, LIMIT, Failure, Where, canonical, cj1, decode, hashed, legacy034,
                   preflight, require, same_digest, shape)


class Reader:
    def __init__(self, store):
        self.store=Path(store)
        self.total=0

    def read(self,path,ctx):
        limit=min(LIMIT["maxDocumentBytes"],LIMIT["maxClosureBytes"]-self.total)
        try:
            flags=os.O_RDONLY | getattr(os,"O_NONBLOCK",0) | getattr(os,"O_NOFOLLOW",0)
            with os.fdopen(os.open(path,flags),"rb") as f:
                st=os.fstat(f.fileno())
                require(stat.S_ISREG(st.st_mode),"InvalidManifest","open",ctx,"regular input file")
                require(st.st_size<=limit,"ResourceLimit","open",ctx,"W0 document/closure bytes",limit,st.st_size)
                raw=f.read(limit+1)
                require(len(raw)<=limit,"ResourceLimit","open",ctx,"W0 read budget",limit,len(raw))
        except OSError as exc:
            raise Failure("MissingObject","open",ctx,"pinned object must be readable",str(path),exc.strerror) from exc
        self.total+=len(raw)
        return raw

    def object(self,key,ctx):
        require(isinstance(key,str) and HASH.fullmatch(key),"Integrity","integrity",ctx,
                "SHA-256 object address","sha256:<64 lowercase hex>",key)
        return self.read(self.store/"objects"/(key[7:]+".cj1"),ctx)


@dataclass(frozen=True,slots=True)
class Pin:
    revision: str
    root: str
    generation: int
    store: Path
    package_bytes: bytes | None
    consumed: int
    provenance: tuple


def select(path, *, revision=None, manifest_hash=None, store=None):
    path=Path(path)
    if path.is_dir(): path=path/"HEAD"
    reader=Reader(store or path.parent)
    ctx=Where(revision=revision)
    raw=reader.read(path,ctx)
    if manifest_hash:
        same_digest(manifest_hash,cj1.sha(raw),ctx,"artifact SHA-256")
    obj=decode(raw,ctx)
    require(isinstance(obj,dict),"InvalidManifest","open",ctx,"input object required")
    if "entry" in obj and "modules" in obj and "project" not in obj:
        raise Failure("HistoricalOnly","open",ctx,"owner decision: frontend.py/034 is archival")
    if "format" in obj:
        require(obj.get("format")=="AURA.Store/1" and set(obj)=={"format","generation","revision","root"},
                "InvalidManifest","open",ctx,"HEAD descriptor AURA.Store/1")
        for k in ("revision","root"):
            require(isinstance(obj[k],str) and HASH.fullmatch(obj[k]),"InvalidManifest","open",ctx.at(k),"SHA-256 address")
        require(type(obj["generation"]) is int,"InvalidManifest","open",ctx.at("generation"),"U32 generation")
        if revision: same_digest(revision,obj["revision"],ctx,"requested HEAD revision","SnapshotChanged")
        return Pin(obj["revision"],obj["root"],obj["generation"],reader.store,None,reader.total,())
    provenance=()
    if "artifact" in obj or "file" in obj or obj.get("profile")=="034.native/canonical-1":
        require(manifest_hash is not None,"InvalidManifest","open",ctx,"typed B0 requires caller manifest hash")
        require(obj.get("file")=="canon.json","InvalidManifest","open",ctx.at("file"),"034 native input filename")
        source=reader.read(path.parent/"canon.json",ctx.at("canon.json"))
        same_digest(obj.get("artifact"),cj1.sha(source),ctx.at("artifact"),"legacy exact bytes")
        # The sealed W0 adapter takes a directory. Give it precisely the bytes captured above.
        try:
            with tempfile.TemporaryDirectory(prefix="aura-w1-") as folder:
                dst=Path(folder)
                (dst/"canon.json").write_bytes(source)
                raw,origin=legacy034.adapt(raw,dst,manifest_hash)
        except (ValueError,TypeError,IndexError,KeyError) as exc:
            code=str(exc) if str(exc) in {"UnsupportedSchema","LegacyShape","MissingTarget","Integrity",
                  "ClosedExport","MissingImport","LiteralOutOfRange","DuplicateID","TypeMismatch","EffectMismatch",
                  "ResourceLimit","DuplicateKey","HistoricalOnly"} else "LegacyShape"
            raise Failure(code,"open",ctx,"typed 034 contract",None,str(exc)) from exc
        provenance=tuple(sorted(origin.items()))
        obj=decode(raw,ctx)
        revision=revision or obj["revisionID"]
    require(isinstance(revision,str) and HASH.fullmatch(revision),"InvalidManifest","open",ctx,
            "detached CJ1 requires independently selected RevisionID")
    require(set(obj)=={"project","modules","snapshot","revision","revisionID"},"InvalidManifest","open",ctx,"W0 Package")
    same_digest(revision,obj["revisionID"],ctx.at("revisionID"),"selected package revision","SnapshotChanged")
    shape("Revision",obj["revision"],ctx.at("revision"))
    same_digest(revision,hashed("revision",obj["revision"]),ctx.at("revision"),"revision content")
    return Pin(revision,obj["revision"]["root"],0,reader.store,raw,reader.total,provenance)


def record(kind,value,ctx):
    if kind=="Module":
        ctx=ctx.at(module=value.get("id") if isinstance(value,dict) and isinstance(value.get("id"),str) else None)
    preflight(kind,value,ctx)
    shape(kind,value,ctx)


def checked_object(reader,key,domain,kind,ctx,owner=None):
    raw=reader.object(key,ctx)
    same_digest(key,cj1.sha(("aura:"+domain+":1\0").encode()+raw),ctx,"content-addressed object bytes")
    obj=decode(raw,ctx)
    if domain=="record":
        keys={"kind","value"} if owner is None else {"kind","owner","value"}
        require(isinstance(obj,dict) and set(obj)==keys and obj["kind"]==kind.lower() and
                (owner is None or owner==obj["owner"]),"InvalidSnapshot","pin",ctx,"typed record owner",owner)
        value=obj["value"]
    else:
        value=obj
    record(kind,value,ctx)
    require(canonical(obj,ctx)==raw,"InvalidCJ1","structure",ctx,"canonical record bytes")
    return value


def load_project(reader,revision,root=None,package_bytes=None):
    ctx=Where(revision=revision)
    if package_bytes is None:
        rev=checked_object(reader,revision,"revision","Revision",ctx.at("revision"))
        if root is not None: same_digest(root,rev["root"],ctx.at("root"),"selected snapshot root","InvalidSnapshot")
        snap=checked_object(reader,rev["root"],"root","Snapshot",ctx.at("snapshot"))
        p=checked_object(reader,snap["project"],"record","Project",ctx.at("project"))
        modules=[]
        for row in snap["records"]:
            m=checked_object(reader,row["hash"],"record","Module",ctx.at("modules",row["id"],module=row["id"]),p["id"])
            require(m["id"]==row["id"],"InvalidSnapshot","pin",ctx.at("records",row["id"]),"module record identity",row["id"],m["id"])
            modules.append(m)
    else:
        pkt=decode(package_bytes,ctx)
        rev,snap,p,modules=(pkt[k] for k in ("revision","snapshot","project","modules"))
        record("Revision",rev,ctx.at("revision"))
        same_digest(revision,pkt["revisionID"],ctx.at("revisionID"),"pinned package identity","SnapshotChanged")
        same_digest(revision,hashed("revision",rev),ctx.at("revision"),"pinned revision content")
        record("Snapshot",snap,ctx.at("snapshot"))
        record("Project",p,ctx.at("project"))
        require(isinstance(modules,list) and modules,"Schema","structure",ctx.at("modules"),"Package.modules")
        for i,m in enumerate(modules): record("Module",m,ctx.at("modules",i))
        require(canonical(pkt,ctx)==package_bytes,"InvalidCJ1","structure",ctx,"exact canonical Package bytes")
        same_digest(root,rev["root"],ctx,"selected root","InvalidSnapshot")
        same_digest(rev["root"],hashed("root",snap),ctx.at("snapshot"),"SnapshotRoot","InvalidSnapshot")
        same_digest(snap["project"],hashed("record",{"kind":"project","value":p}),ctx.at("project"),"Project ContentHash")
        actual={m["id"]:hashed("record",{"kind":"module","owner":p["id"],"value":m}) for m in modules}
        expected={r["id"]:r["hash"] for r in snap["records"]}
        require(expected.keys()==actual.keys(),"MissingObject","pin",ctx.at("records"),"exact module set",
                sorted(expected),sorted(actual))
        for mid,key in expected.items():
            same_digest(key,actual[mid],ctx.at("modules",mid,module=mid),"sealed module")
    require(p["id"]==rev["project"],"InvalidSnapshot","pin",ctx.at("revision","project"),"project owner",p["id"],rev["project"])
    require(modules,"MissingObject","pin",ctx.at("records"),"nonempty module set")
    return {"project":p,"modules":modules,"snapshot":snap,"revision":rev,"revisionID":revision}


def closure(pin):
    reader=Reader(pin.store)
    reader.total=pin.consumed
    pending=[(pin.revision,pin.root,pin.package_bytes)]
    loaded={}
    chosen={}
    while pending:
        rev,root,raw=pending.pop()
        if rev in loaded: continue
        pkg=load_project(reader,rev,root,raw)
        pid=pkg["project"]["id"]
        require(chosen.setdefault(pid,rev)==rev,"InvalidSnapshot","pin",Where(revision=rev),"one revision per selected project")
        loaded[rev]=pkg
        pending.extend((row["revision"],None,None) for row in reversed(pkg["snapshot"]["locks"]))
    return loaded,reader.total
