"""Local SQLite carrier for the existing W0 CJ1 object graph (Core0/Mod/1)."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
import sqlite3
import tempfile

from w1 import frontend
from w1.input import checked_object, load_project
from w1.wire import HASH, LIMIT, Failure, Where, cj1, decode, require, shape
from w2.semantic import compile_result
from w5.inputs import restore


def check(ok, code, reason, where=None):
    require(ok, code, "store", where or Where(), reason)


@dataclass(frozen=True)
class Pin:
    project: str
    revision: str
    root: str
    generation: int


class ObjectReader:
    def __init__(self, db):
        self.db = db
        self.total = 0

    def object(self, key, ctx):
        check(isinstance(key, str) and HASH.fullmatch(key), "Integrity", "invalid content address", ctx)
        row = self.db.execute("SELECT length(raw) FROM objects WHERE address=?", (key,)).fetchone()
        check(row is not None, "MissingObject", "missing pinned CJ1 object " + key, ctx)
        limit = min(LIMIT["maxDocumentBytes"], LIMIT["maxClosureBytes"] - self.total)
        check(0 <= row[0] <= limit, "ResourceLimit", "W0 document/closure byte limit", ctx)
        self.total += row[0]
        return self.db.execute("SELECT raw FROM objects WHERE address=?", (key,)).fetchone()[0]


def locate(rows, identifier, where):
    for item in rows:
        if item["id"] == identifier:
            return item
    raise Failure("MissingTarget", "store", where, "stable ID absent in selected snapshot", identifier, None)


def snapshot_at(reader, pin):
    ctx = Where(revision=pin.revision)
    revision = checked_object(reader, pin.revision, "revision", "Revision", ctx.at("revision"))
    check((revision["project"], revision["root"]) == (pin.project, pin.root),
          "InvalidSnapshot", "pin and immutable revision disagree", ctx)
    return checked_object(reader, pin.root, "root", "Snapshot", ctx.at("snapshot"))


class Store:
    """Single-owner local database. Immutable revisions are retained indefinitely."""
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=20, isolation_level=None)
        try:
            self.db.execute("PRAGMA trusted_schema=OFF")
            version = self.db.execute("PRAGMA user_version").fetchone()[0]
            magic = int.from_bytes(b"AURA","big")
            tag = self.db.execute("PRAGMA application_id").fetchone()[0]
            if version == 0:
                empty = self.db.execute("SELECT 1 FROM sqlite_schema WHERE substr(name,1,7) != 'sqlite_' LIMIT 1").fetchone() is None
                check(empty and tag == 0, "StoreProfile", "refuse initialization of an unrelated SQLite database")
            else:
                check(version == 1 and tag == magic, "UnsupportedSchema", "AURA local SQLite store version")
            mode = self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            check(mode == "delete", "StoreProfile", "local SQLite DELETE journal required")
            self.db.execute("PRAGMA synchronous=EXTRA")
            if version == 0:
                with self.transaction(write=True):
                    self.db.execute("CREATE TABLE IF NOT EXISTS objects(address TEXT PRIMARY KEY,raw BLOB NOT NULL) WITHOUT ROWID")
                    self.db.execute("CREATE TABLE IF NOT EXISTS heads(project TEXT PRIMARY KEY,revision TEXT NOT NULL,root TEXT NOT NULL,generation INTEGER NOT NULL) WITHOUT ROWID")
                    self.db.execute("CREATE TABLE IF NOT EXISTS receipts(project TEXT,request TEXT,base TEXT,base_generation INTEGER NOT NULL,revision TEXT NOT NULL,root TEXT NOT NULL,generation INTEGER NOT NULL,PRIMARY KEY(project,request),UNIQUE(project,generation)) WITHOUT ROWID")
                    self.db.execute("CREATE INDEX IF NOT EXISTS revision_lookup ON receipts(project,revision)")
                    self.db.execute(f"PRAGMA application_id={magic}")
                    self.db.execute("PRAGMA user_version=1")
            elif not self.db.execute("SELECT 1 FROM sqlite_schema WHERE type='index' AND name='revision_lookup'").fetchone():
                self.rebuild_index()
        except BaseException:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.db.close()

    @contextmanager
    def transaction(self, *, write=False):
        self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def _head(self, project):
        row = self.db.execute("SELECT project,revision,root,generation FROM heads WHERE project=?", (project,)).fetchone()
        return Pin(*row) if row else None

    def pin(self, project, *, revision=None):
        with self.transaction():
            if revision is None:
                pin = self._head(project)
            else:
                row = self.db.execute("SELECT project,revision,root,generation FROM receipts WHERE project=? AND revision=? ORDER BY generation LIMIT 1",
                                      (project, revision)).fetchone()
                pin = Pin(*row) if row else None
            check(pin is not None, "MissingTarget", "published project/revision absent")
            snapshot_at(ObjectReader(self.db), pin)
            return pin

    def _put(self, domain, value):
        raw = cj1.encode(value)
        key = cj1.sha(("aura:" + domain + ":1\0").encode("ascii") + raw)
        self.db.execute("INSERT OR IGNORE INTO objects VALUES(?,?)", (key, raw))
        old = self.db.execute("SELECT raw FROM objects WHERE address=?", (key,)).fetchone()[0]
        check(old == raw, "Integrity", "existing object at selected content address is corrupt")
        return key

    def _closure(self, pin):
        reader = ObjectReader(self.db)
        wanted = [(pin.revision, pin.root)]
        packages = {}
        projects = {}
        while wanted:
            rev, root = wanted.pop()
            if rev in packages:
                continue
            p = load_project(reader, rev, root)
            owner = p["project"]["id"]
            check(projects.setdefault(owner, rev) == rev, "InvalidSnapshot", "two revisions of one provider")
            packages[rev] = p
            wanted.extend((lock["revision"], None) for lock in p["snapshot"]["locks"])
        check(packages[pin.revision]["project"]["id"] == pin.project, "InvalidSnapshot", "pinned project identity")
        return [packages[k] for k in sorted(packages)]

    def _publish(self, p, expected, request_id):
        pid = p["project"]["id"]
        rev = p["revisionID"]
        root = p["revision"]["root"]
        ctx = Where(revision=rev)
        check(isinstance(request_id, str) and 0 < len(request_id.encode()) <= 256, "InvalidRequest", "nonempty bounded request ID", ctx)
        check(expected is None or isinstance(expected, Pin) and expected.project == pid, "StaleBase", "expected base project", ctx)
        base = expected.revision if expected else None
        generation = expected.generation if expected else 0
        # Check the byte-level seal before accepting even an idempotent retry.
        check(cj1.digest("revision", p["revision"]) == rev and cj1.digest("root", p["snapshot"]) == root,
              "Integrity", "RevisionID and SnapshotRoot", ctx)
        project_key = self._put("record", {"kind": "project", "value": p["project"]})
        actual = {m["id"]:self._put("record", {"kind":"module","owner":pid,"value":m}) for m in p["modules"]}
        check(len(actual) == len(p["modules"]) and project_key == p["snapshot"]["project"] and
              actual == {r["id"]:r["hash"] for r in p["snapshot"]["records"]}, "Integrity", "source bytes and sealed records", ctx)
        self._put("root", p["snapshot"])
        self._put("revision", p["revision"])
        receipt = self.db.execute("SELECT base,base_generation,revision,root,generation FROM receipts WHERE project=? AND request=?",
                                  (pid, request_id)).fetchone()
        if receipt:
            check(receipt[:4] == (base, generation, rev, root), "RequestReuse", "request ID binds its original candidate and base", ctx)
            return Pin(pid, rev, root, receipt[4])
        check(self._head(pid) == expected, "StaleBase", "expected HEAD revision, root and generation", ctx)
        check(p["revision"]["parents"] == ([base] if base else []), "StaleBase", "linear local history requires the selected parent", ctx)
        if expected:
            old = snapshot_at(ObjectReader(self.db), expected)
            births = {(e["module"],e.get("def")):e["birth"] for e in p["snapshot"]["identities"]}
            check(all(births.get((e["module"],e.get("def"))) == e["birth"] for e in old["identities"]),
                  "IdentityCollision", "retain every previous birth, including tombstones", ctx)
        check(generation < 0xffffffff, "ResourceLimit", "U32 generation exhausted", ctx)
        pin = Pin(pid, rev, root, generation + 1)
        packages = self._closure(pin)
        with tempfile.TemporaryDirectory(prefix="aura-w7-admit-") as tmp:
            path = restore(packages, rev, Path(tmp))
            front = frontend.load(path, revision=rev, store=tmp)
            compile_result(front)
        if expected:
            cursor = self.db.execute("UPDATE heads SET revision=?,root=?,generation=? WHERE project=? AND revision=? AND generation=?",
                                     (rev,root,pin.generation,pid,base,generation))
            check(cursor.rowcount == 1, "StaleBase", "head compare-and-swap failed", ctx)
        else:
            self.db.execute("INSERT INTO heads VALUES(?,?,?,?)", (pid,rev,root,pin.generation))
        self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?)", (pid,request_id,base,generation,rev,root,pin.generation))
        return pin

    def publish(self, package, *, expected, request_id):
        if isinstance(package, bytes):
            p = decode(package, Where())
            check(cj1.encode(p) == package, "InvalidCJ1", "portable input must have exact canonical bytes")
        else:
            p = decode(cj1.encode(package), Where())
        check(isinstance(p, dict) and set(p) == {"project","modules","revision","revisionID","snapshot"}, "InvalidManifest", "exact W0 Package")
        shape("Package", p, Where(revision=p["revisionID"]))
        with self.transaction(write=True):
            return self._publish(p, expected, request_id)

    def _module(self, pin, mid):
        reader = ObjectReader(self.db)
        snapshot = snapshot_at(reader, pin)
        ctx = Where(revision=pin.revision, module=mid)
        row = locate(snapshot["records"], mid, ctx.at("snapshot","records"))
        module = checked_object(reader, row["hash"], "record", "Module", ctx.at("modules",mid), pin.project)
        check(module["id"] == mid, "InvalidSnapshot", "selected module identity", ctx)
        return snapshot, module, row

    def read(self, pin, module, definition, *, part="function", block=None):
        with self.transaction():
            _, m, row = self._module(pin, module)
            ctx = Where(revision=pin.revision, module=module, definition=definition)
            d = locate(m["definitions"], definition, ctx.at("definitions"))
            check(d["kind"] == "function", "InvalidReference", "expected function", ctx)
            if part == "function":
                value = d
            elif part == "signature":
                value = d["body"]["contract"]
            elif part == "block":
                value = locate(d["body"]["blocks"], block, ctx.at("blocks"))
            else:
                raise Failure("InvalidRequest","store",ctx,"projection: function, signature or block")
            return {"pin":asdict(pin),"moduleHash":row["hash"],"projection":part,"value":value}

    def patch_node(self, pin, module, definition, block, node, replacement, *, expected_module_hash, request_id):
        """A stable-ID node replacement; a public projection cannot replace its owner."""
        with self.transaction(write=True):
            snapshot, m, row = self._module(pin, module)
            ctx = Where(revision=pin.revision, module=module, definition=definition, node=node)
            check(row["hash"] == expected_module_hash, "StaleBase", "expected old canonical module hash", ctx)
            d = locate(m["definitions"], definition, ctx.at("definitions"))
            check(d["kind"] == "function", "InvalidReference", "patch owner must be a function", ctx)
            b = locate(d["body"]["blocks"], block, ctx.at("blocks"))
            check(isinstance(replacement, dict) and replacement.get("id") == node, "InvalidReference", "preserve NodeID", ctx)
            if b["terminator"]["id"] == node:
                b["terminator"] = replacement
            else:
                old = locate(b["operations"], node, ctx.at("operations"))
                b["operations"][b["operations"].index(old)] = replacement
            row["hash"] = cj1.module_hash(pin.project, m)
            p = load_project(ObjectReader(self.db), pin.revision, pin.root)
            p["modules"] = [m if x["id"] == module else x for x in p["modules"]]
            p["snapshot"] = snapshot
            root = cj1.digest("root",snapshot)
            p["revision"] = {"project":pin.project,"root":root,"parents":[pin.revision],"changeID":request_id}
            p["revisionID"] = cj1.digest("revision", p["revision"])
            return self._publish(p, pin, request_id)

    def project(self, pin):
        with self.transaction():
            return next(p for p in self._closure(pin) if p["revisionID"] == pin.revision)

    def export(self, pin, folder):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        check(not any(folder.iterdir()), "InvalidRequest", "export requires an empty destination")
        with self.transaction():
            packages = self._closure(pin)
        return restore(packages, pin.revision, folder)

    def build(self, pin, output, *, builder=None, **options):
        if builder is None:
            from w5.driver import build as builder
        with tempfile.TemporaryDirectory(prefix="aura-w7-pin-") as scratch:
            selected = self.export(pin, scratch)
            return builder(selected, Path(output), revision=pin.revision, store=Path(scratch), **options)

    def rebuild_index(self):
        """Check published immutable closures before replacing the derived lookup index."""
        with self.transaction(write=True):
            for row in self.db.execute("SELECT project,revision,root,generation FROM receipts"):
                self._closure(Pin(*row))
            self.db.execute("DROP INDEX IF EXISTS revision_lookup")
            self.db.execute("CREATE INDEX revision_lookup ON receipts(project,revision)")

    def restore_object(self, domain, address, backup):
        """Repair one CJ1 object only from bytes matching its independently selected digest."""
        check(domain in ("record","root","revision") and isinstance(backup,bytes), "InvalidRequest", "object recovery inputs")
        value = decode(backup, Where())
        check(cj1.encode(value) == backup and cj1.digest(domain,value) == address, "Integrity", "backup must match selected CJ1 address")
        with self.transaction(write=True):
            self.db.execute("INSERT INTO objects VALUES(?,?) ON CONFLICT(address) DO UPDATE SET raw=excluded.raw", (address,backup))


def build_sqlite(path, project, output, *, revision=None, **options):
    with Store(path) as db:
        return db.build(db.pin(project,revision=revision), output, **options)


if __name__ == "__main__":
    from w7.store_cli import main
    raise SystemExit(main())
