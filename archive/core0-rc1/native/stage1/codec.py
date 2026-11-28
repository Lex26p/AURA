"""Data-only adapter for Stage 1. The parent ELF owns calls into all Core0 code."""
from contextlib import ExitStack
import ctypes
import hashlib
import json
import mmap
from pathlib import Path

from native.backend import abi as b
from native.backend.api import BackendArena
from native.frontend import abi as f
from native.frontend.capture import address, select
from native.frontend.engine import Arena, Document, ERRORS, RULES
from native.semantic import abi as s
from native.semantic.transport import WireArena
from w1.wire import Failure, Where, LIMIT, bound_tokens, cj1
from w2.artifact import DEFAULT_BUDGET as SIR_BUDGET, SemanticResult, sir_hash
from w3.wire import DEFAULT_BUDGET as OIR_BUDGET, OperationalResult, Problem, oir_hash
from w4.wire import DEFAULT_BUDGET as MIR_BUDGET, MachineResult, mir_hash
from w5.support import bounded, sha
from w7.runner import admission

NATIVE = Path(__file__).resolve().parents[1]
FRONT_BYTES = ctypes.sizeof(Arena)
DOM = ctypes.c_uint32 * s.WORDS
BACK_ERRORS = {v:k for k,v in b.ERROR.items()}
SEM_ERRORS = {v:k for k,v in s.ERROR.items()}


class Codec:
    def __init__(self, work, source, output, cache, exe, project=None, revision=None, store=None):
        self.work, self.source = Path(work), Path(source)
        self.project, self.revision, self.store = project, revision, store
        self.resources = ExitStack()
        self.front = self.sir = self.oir = self.mir = self.assembly = None
        self.cached_oir = None
        self.selection = None
        self._dom = self._merged = None
        self._documents, self._pending, self._seen = [], [], set()
        self._bytes = self._nodes = 0
        self._generation = 0
        self.expected_project = self.expected_root = None
        self.expected_revision = revision
        with (self.work/"arena").open("r+b") as stream:
            self.mapping = mmap.mmap(stream.fileno(),ctypes.sizeof(DOM))
        self.tape = Arena.from_buffer(self.mapping)
        self.dom_mem = DOM.from_buffer(self.mapping)
        tables = json.loads(bounded(NATIVE/"frontend/tables.json"))
        self.template = Arena()
        for slot, key in ((f.SCHEMA,"schema"),(f.VOCAB,"vocabulary")):
            self.template[slot:slot+len(tables[key])] = tables[key]
        self.proof_literals = [bytes.fromhex(value) for value in tables["hashLiterals"]]
        self.sem_literals = json.loads(bounded(NATIVE/"semantic/literals.json"))
        self.back_literals = json.loads(bounded(NATIVE/"backend/literals.json"))

    def close(self):
        if self._merged is not None:
            self._merged.mem = None
        self._dom = self._merged = self.tape = self.dom_mem = None
        self._documents.clear()
        try:
            self.mapping.close()
        finally:
            self.resources.close()

    def pin(self):
        if self.selection is None:
            self.selection = self.resources.enter_context(select(
                self.source,project=self.project,revision=self.revision,store=self.store))
        return self.selection

    def _tape_input(self, raw):
        if len(raw) > f.CAPACITY:
            raise Failure("ResourceLimitExceeded","structure",Where(self.expected_revision),
                          "W8.5 input bytes",f.CAPACITY,len(raw))
        self.raw = raw
        ctypes.memmove(self.tape,self.template,FRONT_BYTES)
        self.tape[:len(raw)] = raw
        return [len(raw)]

    def _stored_package(self, revision, root=None, owner=None):
        # W0 storage adapter only unpacks immutable carrier records. Hash the
        # exact stored bytes, check wrapper ownership, and submit the resulting
        # canonical envelope to the ordinary native schema and proof passes.
        where = Where(revision)
        def require(ok, code, reason):
            if not ok:
                raise Failure(code,"pin",where,reason)
        def get(key, domain):
            data = self.selection.get(address(key),where)
            require(len(data)<=f.CAPACITY,"ResourceLimit","W8.5 carrier object budget")
            require(sha(b"aura:"+domain.encode()+b":1\0"+data)==key,"Integrity","stored object address")
            try:
                obj = json.loads(data,object_pairs_hook=cj1.object_pairs)
                require(cj1.wire(obj)==data,"InvalidCJ1","canonical stored object bytes")
            except (ValueError,TypeError,RecursionError) as exc:
                raise Failure("InvalidCJ1","pin",where,"stored object encoding") from exc
            return obj
        try:
            rev = get(revision,"revision")
            pid = rev["project"]
            require((root is None or root==rev["root"]) and (owner is None or owner==pid),
                    "InvalidSnapshot","selected store root and project owner")
            snap = get(rev["root"],"root")
            project = get(snap["project"],"record")
            require(set(project)=={"kind","value"} and project["kind"]=="project",
                    "InvalidSnapshot","project record wrapper")
            modules, size = [], 0
            require(isinstance(snap["records"],list),"InvalidSnapshot","snapshot record index")
            for item in snap["records"]:
                mod = get(item["hash"],"record")
                require(set(mod)=={"kind","owner","value"} and mod["kind"]=="module" and
                        mod["owner"]==pid,"InvalidSnapshot","module record wrapper and owner")
                size += len(cj1.wire(mod["value"]))
                require(size<=f.CAPACITY,"ResourceLimit","W8.5 package bytes")
                modules.append(mod["value"])
            self.expected_project, self.expected_root, self.expected_revision = pid, rev["root"], revision
            return cj1.wire({"modules":modules,"project":project["value"],"revision":rev,
                             "revisionID":revision,"snapshot":snap})
        except (KeyError,IndexError,TypeError) as exc:
            raise Failure("InvalidSnapshot","pin",where,"W0 carrier fields") from exc

    def front_open(self):
        selected = self.pin()
        self._generation = selected.generation
        raw = selected.raw
        if raw is None:
            raw = self._stored_package(selected.revision,selected.root,selected.project)
        return self._tape_input(raw)

    def front_head(self):
        doc = Document(self.raw,self.tape)
        _, rev, root, gen = [doc.value(i) for i in self.tape[f.SELECTED:f.SELECTED+4]]
        if self.revision is not None and rev != self.revision:
            raise Failure("SnapshotChanged","pin",Where(self.revision),"selected HEAD revision")
        if type(gen) is not int or not 0<=gen<=0xffffffff:
            raise Failure("InvalidManifest","pin",Where(rev),"U32 generation")
        self._generation = gen
        return self._tape_input(self._stored_package(rev,root))

    def front_next(self):
        doc = Document(self.raw,Arena.from_buffer_copy(self.tape))
        doc.revision,doc.root,doc.project = [doc.value(self.tape[f.READER+i]) for i in (4,15,5)]
        if self.tape[f.NONCANON]:
            raise Failure("InvalidCJ1","structure",Where(doc.revision),"canonical package encoding")
        if self.expected_revision is not None and self.expected_revision!=doc.revision:
            raise Failure("SnapshotChanged","pin",Where(self.expected_revision),"selected revision")
        if ((self.expected_root is not None and self.expected_root!=doc.root)
                or (self.expected_project is not None and self.expected_project!=doc.project)):
            raise Failure("InvalidSnapshot","pin",Where(doc.revision),"selected root and owner")
        self._bytes += len(self.raw)
        self._nodes += doc.count
        if self._bytes>f.CAPACITY or self._nodes>f.MAX_NODES or len(self._documents)>=128:
            raise Failure("ResourceLimit","pin",Where(doc.revision),"W8.5 closure budget")
        self._documents.append(doc)
        self._seen.add(doc.revision)
        count = self.tape[f.LOCK_COUNT]
        if count>128:
            raise Failure("ResourceLimit","pin",Where(doc.revision),"locked packages")
        for index in reversed(self.tape[f.LOCK_ROWS:f.LOCK_ROWS+count]):
            key = address(doc.value(index))
            if key not in self._seen:
                if len(self._seen)>=128:
                    raise Failure("ResourceLimit","pin",Where(doc.revision),"locked packages")
                self._seen.add(key)
                self._pending.append(key)
        if self._pending:
            return self._tape_input(self._stored_package(self._pending.pop()))
        self._merged = Document.join(self._documents)
        ctypes.memmove(self.tape,self._merged.mem,FRONT_BYTES)
        self._merged.mem = self.tape
        return [0]

    def front_digest(self):
        digest = hashlib.sha256()
        count = self.tape[f.PARTS]
        if not 0<count<=(f.DIGEST-f.SPANS)//2:
            raise ValueError("invalid native CJ1 digest spans")
        for i in range(count):
            pos,n = self.tape[f.SPANS+2*i:f.SPANS+2*i+2]
            part = (self.proof_literals[pos-f.CAPACITY] if pos>=f.CAPACITY else self._merged.raw[pos:pos+n])
            if len(part)!=n: raise ValueError("invalid native CJ1 digest extent")
            digest.update(part)
        self.tape[f.DIGEST:f.DIGEST+32] = digest.digest()

    def front_export(self):
        first = self._documents[0]
        self.front = self._merged.result(first.project,first.revision,first.root,self._generation)
        admission(self.front.model()["packages"])
        # Single-package joins point their origin rows at the same Document;
        # release its exported mmap view before that cyclic object is collected.
        self._merged.mem = None
        self._merged = None
        self._documents.clear()

    def front_fault(self, code, phase):
        stage = ("structure","structure","binding","integrity")[phase]
        if phase:
            doc = self._merged if phase>=2 else Document(self.raw,self.tape)
            doc.check(code,stage,self.expected_revision)
        raise Failure(ERRORS.get(code,"InvalidEvidence"),stage,Where(self.expected_revision),
                      RULES.get(code,"CJ1 decoder"),actual={"offset":self.tape[f.FAULT]})

    def integer_range(self, offset):
        raise Failure("IntegerRange","structure",Where(self.expected_revision),"CJ1 UIntToken/1",actual={"offset":offset})

    def _init_dom(self, cls, literals, budget):
        dom = cls(literals,budget)
        ctypes.memmove(self.dom_mem,dom.mem,ctypes.sizeof(DOM))
        dom.mem = self.dom_mem
        self._dom = dom
        return dom

    def semantic_input(self):
        dom = self._init_dom(WireArena,self.sem_literals,SIR_BUDGET)
        dom.capture(self.front.model())

    def materialize(self):
        self._dom.materialize()

    def semantic_fault(self, code, phase):
        mem,dom = self.dom_mem,self._dom
        name = SEM_ERRORS.get(code,"InvalidEvidence")
        stage = ("type","type","type","builder","validation")[phase]
        ctx = dom.locations.get(mem[s.BLAME],Where(self.front.revision))
        if phase in (0,2) and mem[s.EFFECT_BOUND_BLOCK]:
            owner = dom.locations.get(mem[s.EFFECT_FUNCTION],ctx)
            ctx = owner.at("blocks",dom.read(mem[s.EFFECT_BOUND_BLOCK]),node=ctx.node)
        def detail(slot):
            return dom.read(mem[slot]) if mem[slot] else None
        raise Failure(name,stage,ctx,detail(s.FAULT_RULE) or "native semantic pass",
                      detail(s.FAULT_EXPECTED),detail(s.FAULT_ACTUAL))

    def _export_value(self, h):
        value = self._dom.read(h)
        raw = cj1.wire(value)
        if len(raw)>LIMIT["maxClosureBytes"]:
            raise Problem("ResourceLimit","native artifact bytes")
        bound_tokens(raw,Where(self.front.revision))
        return value,raw

    def semantic_export(self, h):
        value,raw = self._export_value(h)
        if ((value["revision"],value["root"]) != (self.front.revision,self.front.root)
                or value["sirHash"]!=sir_hash(value)):
            raise Problem("SnapshotMismatch","native SIR handoff")
        self.sir = SemanticResult(self.front.revision,self.front.root,value["sirHash"],raw)

    def _back(self, budget):
        return self._init_dom(BackendArena,self.back_literals,budget)

    def oir_input(self):
        return [self._back(OIR_BUDGET).store(self.sir.model())]

    def mir_input(self):
        return [self._back(MIR_BUDGET).store(self.oir.model())]

    def assembly_input(self):
        return [self._back(MIR_BUDGET).store(self.mir.model())]

    def _candidate(self, machine, h, cached=False):
        if cached:
            raw = self.cached_oir
            if not isinstance(raw,bytes) or len(raw)>LIMIT["maxClosureBytes"]:
                raise Problem("InvalidEvidence","missing or oversized retained OIR")
            bound_tokens(raw,Where(self.front.revision))
            value = json.loads(raw,object_pairs_hook=cj1.object_pairs)
            if cj1.wire(value)!=raw:
                raise Problem("Integrity","canonical cached OIR")
        else:
            self.materialize()
            value,raw = self._export_value(h)
        source = self.oir if machine else self.sir
        key, upstream = ("mirHash","oirHash") if machine else ("oirHash","sirHash")
        upstream_hash = self.oir.oir_hash if machine else self.sir.sir_hash
        if ((value.get("revision"),value.get("root"),value.get(upstream)) !=
                (self.front.revision,self.front.root,upstream_hash)):
            raise Problem("SnapshotMismatch","native "+key+" parent")
        digest = mir_hash(value) if machine else oir_hash(value)
        if value.get(key)!=digest:
            raise Problem("Integrity",key)
        self._candidate_raw, self._candidate_digest = raw,digest
        self._candidate_type = key
        dom = self._back(MIR_BUDGET if machine else OIR_BUDGET)
        return [dom.store(source.model()),dom.store(value),dom.string(key)]

    def oir_capture(self, h): return self._candidate(False,h)
    def oir_cached(self, h): return self._candidate(False,h,cached=True)
    def mir_capture(self, h): return self._candidate(True,h)

    def hash_equal(self, stated, calculated):
        if (not stated or self._dom.read(stated)!=self._candidate_digest
                or self._dom.read(calculated)!=self._candidate_digest):
            raise Problem("Integrity","native detached IR digest")

    def oir_accept(self):
        if self._candidate_type!="oirHash": raise Problem("InvalidEvidence","missing OIR")
        self.oir = OperationalResult(self.front.revision,self.front.root,self.sir.sir_hash,
                                     self._candidate_digest,self._candidate_raw)
        self._candidate_raw = self._candidate_type = None

    def mir_accept(self):
        if self._candidate_type!="mirHash": raise Problem("InvalidEvidence","missing MIR")
        self.mir = MachineResult(self.front.revision,self.front.root,self.oir.oir_hash,
                                 self._candidate_digest,self._candidate_raw)
        self._candidate_raw = self._candidate_type = None

    def backend_fault(self, code):
        slot = self.dom_mem[s.FAULT_RULE]
        raise Problem(BACK_ERRORS.get(code,"InvalidEvidence"),self._dom.read(slot) if slot else "native backend")

    def assembly_export(self, h):
        chunks = self._dom.read(h)
        if not isinstance(chunks,list) or not all(isinstance(v,str) for v in chunks):
            raise Problem("InvalidEvidence","native assembly text fragments")
        self.assembly = "".join(chunks)

    _OPS = frozenset(("front_open","front_head","front_next","front_digest","front_export","front_fault",
                      "integer_range","semantic_input","materialize","semantic_fault","semantic_export",
                      "oir_input","mir_input","assembly_input","oir_capture","oir_cached","mir_capture",
                      "hash_equal","oir_accept","mir_accept","backend_fault","assembly_export"))

    def command(self, name, args):
        if name not in self._OPS:
            raise ValueError("unregistered wire operation: "+name)
        return getattr(self,name)(*args) or []
