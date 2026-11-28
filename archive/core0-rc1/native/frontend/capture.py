"""Read one immutable portable or content-addressed selection using existing storage formats."""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from w1.input import Reader
from w1.wire import Failure, HASH, Where
from .abi import NONCANON, SELECTED, START, STOP
from .engine import CAPACITY, sha


@dataclass(frozen=True)
class Capture:
    raw: bytes
    revision: str | None = None
    root: str | None = None
    generation: int = 0
    project: str | None = None


@dataclass(frozen=True)
class Selection:
    raw: bytes | None
    get: object
    revision: str | None
    root: str | None
    generation: int
    project: str | None


def address(value):
    if not isinstance(value,str) or HASH.fullmatch(value) is None:
        raise Failure("Integrity","pin",Where(),"W0 content address",actual=value)
    return value


@contextmanager
def database(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, isolation_level=None)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        if (db.execute("PRAGMA application_id").fetchone()[0], db.execute("PRAGMA user_version").fetchone()[0]) != (
                int.from_bytes(b"AURA","big"), 1):
            raise Failure("UnsupportedSchema","open",Where(),"AURA SQLite profile 1")
        yield db
    finally:
        db.close()


def pick(image, doc, role, count, context):
    status = image.calls["storePick"](doc.mem,role)
    doc.check(status,"pin",context.revision)
    return doc.mem[SELECTED:SELECTED+count]


@contextmanager
def select(source, *, project=None, revision=None, store=None, after_pin=None):
    path = Path(source)
    reader = Reader(store or (path if path.is_dir() else path.parent))
    if project is not None:
        with database(path) as db:
            if revision is None:
                row = db.execute("SELECT revision,root,generation FROM heads WHERE project=?", (project,)).fetchone()
            else:
                row = db.execute("SELECT revision,root,generation FROM receipts WHERE project=? AND revision=? "
                                 "ORDER BY generation LIMIT 1", (project,revision)).fetchone()
            if not row:
                raise Failure("MissingObject","pin",Where(revision),"selected SQLite revision")
            rev, root, generation = row
            def get(key, where):
                maximum = 16 << 20
                row = db.execute("SELECT length(raw),substr(raw,1,?) FROM objects WHERE address=?",
                                 (maximum+1,address(key))).fetchone()
                if row is None:
                    raise Failure("MissingObject","pin",where,"pinned SQLite object",key)
                if row[0] > maximum:
                    raise Failure("ResourceLimit","pin",where,"object bytes",maximum,row[0])
                return row[1]
            if after_pin:
                after_pin()
            yield Selection(None, cached(get),rev,root,generation,project)
            return
    raw = reader.read(path/"HEAD" if path.is_dir() else path, Where(revision))
    if after_pin:
        after_pin()
    yield Selection(raw,cached(reader.object),revision,None,0,None)


def cached(fetch):
    cache = {}
    total = 0
    def get(key, ctx):
        nonlocal total
        address(key)
        if key not in cache:
            raw = fetch(key,ctx)
            total += len(raw)
            if total > 64 << 20:
                raise Failure("ResourceLimit","pin",ctx,"W0 closure byte budget")
            cache[key] = raw
        return cache[key]
    return get


def capture(image, selected):
    raw, revision = selected.raw, selected.revision
    if raw is None:
        return assemble(image,selected.get,revision,selected.root,selected.generation,selected.project)
    doc = image.decode(raw,Where(revision))
    if pick(image,doc,5,1,Where(revision))[0]:
        _, rev, root, generation = (doc.value(i) for i in pick(image,doc,0,4,Where(revision)))
        if revision is not None and rev != revision:
            raise Failure("SnapshotChanged","pin",Where(revision),"selected HEAD revision",revision,rev)
        return assemble(image,selected.get,rev,root,generation,None)
    # Attach the claimed ID to structural diagnostics when the caller supplied
    # no pin. The native digest check still has to establish its identity.
    if revision is None:
        claimed = doc.items[0]["revisionID"]
        if isinstance(claimed,str) and HASH.fullmatch(claimed):
            revision = claimed
    return Capture(raw,revision), doc


def assemble(image, get, revision, root, generation, owner):
    ctx = Where(address(revision))
    if type(generation) is not int or not 0 <= generation <= 0xffffffff:
        raise Failure("InvalidManifest","pin",ctx,"generation must be U32")
    def read(key, domain):
        raw = get(address(key),ctx)
        if sha(b"aura:"+domain.encode()+b":1\0"+raw) != key:
            raise Failure("Integrity","pin",ctx,"immutable object address",key)
        doc = image.decode(raw,ctx)
        if doc.mem[NONCANON]:
            raise Failure("InvalidCJ1","pin",ctx,"canonical stored object")
        return raw,doc
    rev_bytes, rev = read(revision,"revision")
    rn,pn = pick(image,rev,1,2,ctx)
    pid = rev.value(pn)
    if root is None:
        root = address(rev.value(rn))
    if rev.value(rn) != address(root) or owner is not None and owner != pid:
        raise Failure("InvalidSnapshot","pin",ctx,"pinned root and owner")
    snap_bytes, snap = read(root,"root")
    pn,rn = pick(image,snap,2,2,ctx)
    def unwrap(key, role):
        raw, doc = read(key,"record")
        selected = pick(image,doc,role,2 if role==3 else 3,ctx)
        if role == 4 and doc.value(selected[2]) != pid:
            raise Failure("InvalidSnapshot","pin",ctx,"stored module owner",pid,doc.value(selected[2]))
        i = selected[1]
        return raw[doc.mem[START+i]:doc.mem[STOP+i]]
    primary = unwrap(snap.value(pn),3)
    records = snap.value(rn)
    if not isinstance(records,list):
        raise Failure("Schema","pin",ctx.at("snapshot","records"),"record index is an array")
    modules = []
    remaining = CAPACITY-len(primary)-len(rev_bytes)-len(snap_bytes)
    for record in records:
        if not isinstance(record,dict) or "hash" not in record:
            raise Failure("Schema","pin",ctx,"module record address")
        module = unwrap(record["hash"],4)
        remaining -= len(module)
        if remaining < 0:
            raise Failure("ResourceLimitExceeded","pin",ctx,"bounded package bytes")
        modules.append(module)
    # W0's portable envelope embeds these exact, previously selected byte spans.
    raw = b''.join((b'{"modules":[',b','.join(modules),b'],"project":',primary,b',"revision":',rev_bytes,
                    b',"revisionID":"',revision.encode("ascii"),b'","snapshot":',snap_bytes,b'}'))
    return Capture(raw,revision,root,generation,pid), image.decode(raw,ctx)
