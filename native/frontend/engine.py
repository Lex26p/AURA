"""Linux ABI transport, bounded tape export and immutable W2 handoff."""
from contextlib import ExitStack
from _ctypes import dlclose
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
from time import perf_counter_ns

from native.cj1.provider import selection
from w1.frontend import Result
from w1.wire import Failure, Where, cj1
from . import abi as tape
from .abi import WORDS, CAPACITY, MAX_NODES, READER, TYPE_COUNT, TYPE_NODES

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "evidence/bootstrap/w8.5"
SOURCE = Path(__file__).resolve().parent
WORD = ctypes.c_uint32
Arena = WORD * WORDS
ERRORS = {
    1:"InvalidCJ1", 2:"InvalidUTF8", 3:"DuplicateKey", 4:"ResourceLimitExceeded",
    5:"InvalidCJ1", 6:"IntegerRange", 7:"SchemaKey", 8:"Schema", 9:"UnsupportedSchema",
    10:"DuplicateID", 11:"MissingTarget", 12:"InvalidReference", 13:"PrivateAccess",
    14:"MissingImport", 15:"ClosedExport", 16:"ContractMismatch", 17:"ModuleCycle",
    18:"InvalidSnapshot", 19:"Integrity", 20:"MissingObject", 21:"InvalidOwnershipTree",
    22:"BadTarget", 23:"BadField", 24:"BadVariant", 25:"IncompleteMatch",
    26:"UnsupportedProfile", 27:"BadTag", 28:"BadTerminator", 29:"UnknownRequiredOp", 30:"LiteralOutOfRange",
    31:"InvalidManifest",33:"MissingTarget",34:"MissingTarget",
}
RULES = {
    1:"exact canonical CJ1 encoding",4:"bounded Core0 frontend arena",8:"normative Core0 schema rule",
    9:"supported wire version",10:"unique ID in owner",11:"target ID must exist",
    12:"reference kind must match its target",13:"referenced declaration must be public",
    14:"a direct import must authorize the reference",15:"view and slot must be published",
    16:"public declaration and interface hash must match",17:"acyclic Mod/1 imports (ImportCycle)",
    18:"snapshot metadata must match the selected revision and project",19:"content hash must match (InvalidHash)",
    20:"all selected records must exist",21:"birth registry owner must exist",
    22:"branch must select a block of the function",23:"field belongs to the selected record",
    24:"case belongs to the selected variant set",25:"declared cases cover the result",
    26:"supported Core0 language and target profile",27:"declared result tag",
    28:"terminator operation in terminator position",29:"known required OpID and version",
    30:"literal fits its declared width",31:"W0 portable envelope or store selector",
    33:"module ID belongs to the selected provider (MissingModule)",
    34:"definition ID belongs to the selected module (MissingDefinition)",
}


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Image:
    """The application chooses no path or native symbol. The owner registry pins both."""

    def __init__(self, *, implementation_dir=None):
        if platform.system() != "Linux" or platform.machine() != "x86_64":
            raise Failure("UnsupportedProfile", "open", Where(), "linux-x64/1 frontend")
        directory = Path(implementation_dir) if implementation_dir else EVIDENCE
        sources = directory if implementation_dir else SOURCE
        manifest_bytes = (directory/"component.json").read_bytes()
        if implementation_dir is None:
            owner = json.loads((ROOT/"manifests/native-frontend.json").read_bytes())
            if (owner.get("format") != "AURA.BootstrapMigration.Frontend/1" or
                owner.get("target") != "linux-x64/1" or
                sha((ROOT/"manifests/migration.json").read_bytes()) != owner["inherits"]["sha256"] or
                sha(manifest_bytes) != owner["componentManifestSHA256"]):
                raise Failure("Integrity","open",Where(),"frontend component receipt")
        info = json.loads(manifest_bytes)
        raw = (directory/"frontend.so").read_bytes()
        data = (sources/"tables.json").read_bytes()
        if (info["smokeOnly"] or info["target"] != "linux-x64/1" or
            (sha(raw), sha(data), sha((sources/"frontend.cj1").read_bytes()), sha((ROOT/"schemas/core0.json").read_bytes()))
            != (info["image"], info["tables"], info["source"], info["normativeSchema"])):
            raise Failure("Integrity","open",Where(),"frontend image, source and schema tables")
        tables = json.loads(data)
        self.template = Arena()
        self.template[tape.SCHEMA:tape.SCHEMA+len(tables["schema"])] = tables["schema"]
        self.template[tape.VOCAB:tape.VOCAB+len(tables["vocabulary"])] = tables["vocabulary"]
        self.literals = [bytes.fromhex(value) for value in tables["hashLiterals"]]
        self.resources = ExitStack()
        try:
            fd = os.memfd_create("AURA-frontend", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | getattr(os,"MFD_EXEC",0))
            self.resources.callback(os.close, fd)
            with os.fdopen(os.dup(fd),"wb") as stream:
                stream.write(raw)
            os.fchmod(fd,0o500)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                        fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW)
            self.library = ctypes.CDLL(f"/proc/self/fd/{fd}")
            # dlopen caches pathnames. Unload before closing the descriptor so a
            # future image using the same fd number cannot resolve to an older ELF.
            self.resources.callback(dlclose,self.library._handle)
            self.calls = {}
            self.resources.callback(self.calls.clear)
            for name, n in (("decode",1),("schema",0),("resolve",0),("validateBodies",0),
                            ("prepareProof",1),("compareProof",0),("storePick",1),("storeLocks",0)):
                fn = getattr(self.library, info["symbols"][name])
                fn.argtypes = [ctypes.POINTER(WORD), *([WORD]*n)]
                fn.restype = WORD
                self.calls[name] = fn
            self.numbers = self.resources.enter_context(selection("native", reference=cj1.integer))
        except BaseException:
            self.resources.close()
            raise
        self.metrics = dict(image=info["image"], decodeNs=0, structureNs=0, resolveNs=0,
                            documents=0, integers=0, hashes=0)

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.resources.close()

    def decode(self, raw, where=Where()):
        if len(raw) > CAPACITY:
            raise Failure("ResourceLimitExceeded","structure",where,"W8.5 input bytes",CAPACITY,len(raw))
        started = perf_counter_ns()
        arena = Arena.from_buffer_copy(self.template)
        arena[:len(raw)] = raw
        try:
            for _ in range(MAX_NODES + 1):
                code = self.calls["decode"](arena, len(raw))
                if code != 256:
                    break
                row = arena[tape.PENDING]
                if row >= MAX_NODES:
                    raise RuntimeError("invalid native numeric request")
                lo, hi = arena[tape.START+row], arena[tape.STOP+row]
                if not 0 <= lo < hi <= len(raw):
                    raise RuntimeError("invalid native numeric span")
                self.metrics["integers"] += 1
                try:
                    number = self.numbers.integer(raw[lo:hi].decode("ascii"))
                except ValueError as error:
                    if str(error) != "IntegerRange":
                        raise
                    raise Failure("IntegerRange","structure",where,"CJ1 UIntToken/1",actual={"offset":lo}) from error
                arena[tape.VALUE+row] = number
            else:
                raise Failure("ResourceLimitExceeded","structure",where,"numeric request budget")
            if code:
                raise Failure(ERRORS[code],"structure",where,"CJ1 decoder",actual={"offset":arena[tape.FAULT]})
            self.metrics["documents"] += 1
            return Document(raw, arena)
        finally:
            self.metrics["decodeNs"] += perf_counter_ns() - started

    def inspect_package(self, document, *, revision=None, root=None, project=None):
        mem = document.mem
        if mem[tape.NONCANON]:
            raise Failure("InvalidCJ1","structure",Where(revision),"canonical package encoding")
        started = perf_counter_ns()
        code = self.calls["schema"](mem)
        self.metrics["structureNs"] += perf_counter_ns() - started
        document.check(code, "structure", revision)
        chosen = document.value(mem[READER+4])
        selected_root = document.value(mem[READER+15])
        owner = document.value(mem[READER+5])
        if revision is not None and chosen != revision:
            raise Failure("SnapshotChanged","pin",Where(revision).at("revisionID"),"pinned revision",revision,chosen)
        if root is not None and root != selected_root or project is not None and project != owner:
            raise Failure("InvalidSnapshot","pin",Where(chosen),"pinned root and owner")
        document.revision, document.root, document.project = chosen, selected_root, owner
        count = mem[TYPE_COUNT]
        if count > document.count:
            raise RuntimeError("invalid type index count")
        document.type_references = [{"revision":chosen,"path":Where().at(*document.paths[i]).field,
                                     "value":document.value(i)} for i in mem[TYPE_NODES:TYPE_NODES+count]]
        document.check(self.calls["storeLocks"](mem),"pin",chosen)
        count = mem[tape.LOCK_COUNT]
        if count > 128:
            raise RuntimeError("invalid lock index count")
        return [document.value(i) for i in mem[tape.LOCK_ROWS:tape.LOCK_ROWS+count]]

    def bind(self, documents, generation, *, on_structural=None):
        document = Document.join(documents)
        mem = document.mem
        chosen = documents[0].revision
        started = perf_counter_ns()
        document.check(self.calls["resolve"](mem), "binding", chosen)
        document.check(self.calls["validateBodies"](mem), "binding", chosen)
        for i in range(MAX_NODES + 16):
            request = self.calls["prepareProof"](mem, i)
            if request != 257:
                document.check(request, "integrity", chosen)
                break
            count = mem[tape.PARTS]
            if not 0 < count <= (tape.DIGEST-tape.SPANS)//2:
                raise RuntimeError("invalid hash fragment count")
            digest = hashlib.sha256()
            for j in range(count):
                start, size = mem[tape.SPANS+2*j:tape.SPANS+2*j+2]
                if start >= CAPACITY:
                    fragment = self.literals[start-CAPACITY]
                else:
                    fragment = document.raw[start:start+size]
                if len(fragment) != size:
                    raise RuntimeError("invalid hash span")
                digest.update(fragment)
            mem[tape.DIGEST:tape.DIGEST+32] = digest.digest()
            self.metrics["hashes"] += 1
            document.check(self.calls["compareProof"](mem), "integrity", chosen)
        else:
            raise Failure("ResourceLimitExceeded","integrity",Where(chosen),"digest request count")
        self.metrics["resolveNs"] += perf_counter_ns() - started
        return document.result(documents[0].project,chosen,documents[0].root,generation,on_structural)

    def project(self, document, *, revision=None, root=None, generation=0, project=None):
        self.inspect_package(document, revision=revision, root=root, project=project)
        return self.bind([document],generation)


class Document:
    """Marshal typed native tape nodes. No source JSON parsing, lookup or link resolution."""

    def __init__(self, raw, mem):
        self.raw, self.mem = raw, mem
        self.items, self.paths = {}, {}
        self.count = mem[tape.COUNT]
        if not 0 < self.count <= MAX_NODES:
            raise RuntimeError("invalid native tape length")
        self._export(0, ())

    def _export(self, i, path):
        m = self.mem
        kind, end = m[tape.KIND+i], m[tape.END+i]
        if not i < end <= self.count:
            raise RuntimeError("invalid native subtree")
        self.paths[i] = path
        if kind in (1,2):
            value = {} if kind == 1 else []
            j = i+1
            while j < end:
                if kind == 1:
                    k = self._export(j, path)
                    j += 1
                    value[k] = self._export(j, (*path,k))
                    self.paths[j-1] = (*path,k)
                else:
                    value.append(self._export(j, (*path,len(value))))
                j = m[tape.END+j]
        elif kind in (3,4):
            start, length = m[tape.TEXTSTART+i], m[tape.TEXTLEN+i]
            if start + length > CAPACITY:
                raise RuntimeError("invalid native string span")
            value = bytes(m[tape.TEXT+start:tape.TEXT+start+length]).decode("utf8")
        elif kind in (5,6,7,8):
            value = (m[tape.VALUE+i], True, False, None)[kind-5]
        else:
            raise RuntimeError("invalid native node")
        self.items[i] = value
        return value

    def value(self, row):
        return self.items[row]

    @classmethod
    def join(cls, documents):
        raw_size = sum(len(d.raw) for d in documents)
        rows = sum(d.count for d in documents)
        if rows > MAX_NODES or raw_size > CAPACITY or len(documents) > 128:
            raise Failure("ResourceLimitExceeded","pin",Where(documents[0].revision),
                          "closure exceeds W8.5 arena", [CAPACITY,MAX_NODES,128],[raw_size,rows,len(documents)])
        # Copy only the public tape. Scratch areas remain private to each phase.
        first = documents[0]
        merged = cls(first.raw, Arena.from_buffer_copy(first.mem)) if len(documents)>1 else first
        merged.owners = {}
        merged.documents = documents
        row = pos = chars = 0
        for index, d in enumerate(documents):
            m, src = merged.mem, d.mem
            m[tape.ROOTS+index] = row
            for i in range(d.count):
                merged.owners[row+i] = d
                if index:
                    for base, offset in ((tape.KIND,0),(tape.VALUE,0),(tape.TEXTLEN,0),(tape.END,row),
                                         (tape.START,pos),(tape.STOP,pos),(tape.TEXTSTART,chars)):
                        m[base+row+i] = src[base+i]+offset
                    merged.items[row+i], merged.paths[row+i] = d.items[i], d.paths[i]
            size = src[tape.CURSOR]
            if index:
                m[pos:pos+len(d.raw)] = d.raw
                m[tape.TEXT+chars:tape.TEXT+chars+size] = src[tape.TEXT:tape.TEXT+size]
            row += d.count
            pos += len(d.raw)
            chars += size
        merged.raw = b"".join(d.raw for d in documents)
        merged.count = merged.mem[tape.COUNT] = rows
        merged.mem[tape.PACKAGE_COUNT] = len(documents)
        return merged

    def check(self, code, stage, revision):
        if not code:
            return
        row = self.mem[tape.FAULT]
        origin = getattr(self,"owners",{}).get(row,self)
        loc = Where(getattr(origin,"revision",revision))
        path = self.paths.get(row, ())
        parent = origin.items[0]
        for depth, part in enumerate(path):
            loc = loc.at(part)
            parent = parent[part]
            if isinstance(parent,dict) and isinstance(parent.get("id"),str):
                role = path[:depth+1]
                if len(role) == 3 and role[:2] == ("snapshot","records"):
                    loc = loc.at(module=parent["id"])
                if len(role) >= 2:
                    owner = {"modules":"module","definitions":"definition","operations":"node"}.get(role[-2])
                    if owner:
                        loc = loc.at(**{owner:parent["id"]})
                if part == "terminator":
                    loc = loc.at(node=parent["id"])
        if code not in ERRORS:
            raise RuntimeError(f"unknown native frontend status {code}")
        if code == 13 and self.mem[tape.FAULT_DEF] != tape.MISSING:
            loc = loc.at(definition=self.value(self.mem[tape.FAULT_DEF]))
        raise Failure(ERRORS[code],stage,loc,RULES.get(code,ERRORS[code]),actual={"nativeCode":code})

    def result(self, owner, revision, root, generation, on_structural=None):
        mem = self.mem
        def rows(count_slot, base, width):
            count = mem[count_slot]
            if count > MAX_NODES:
                raise RuntimeError("invalid native result count")
            for n in range(count):
                yield mem[base+n*width:base+(n+1)*width]
        def module(row):
            return [self.owners[row].project,self.value(row)["id"]]
        order = [module(row) for row, in rows(tape.MODULE_COUNT,tape.MODULES,1)]
        definitions = [{"owner":module(m),"definition":self.value(d)["id"],"kind":self.value(d)["kind"]}
                       for m,d in rows(tape.DEF_COUNT,tape.DEFS,2)]
        exports = [{"owner":module(m),"view":self.value(e)["view"],"slot":self.value(e)["id"],
                    "definition":self.value(e)["target"]} for m,e in rows(tape.EXPORT_COUNT,tape.EXPORTS,2)]
        edges = [{"kind":"directImport","from":module(m),"to":module(dest),"binding":self.value(e)["id"],
                  "view":self.value(e)["view"],"slot":self.value(e)["slot"],"definition":self.value(e)["expected"]["def"]}
                 for m,e,dest in rows(tape.IMPORT_COUNT,tape.IMPORTS,3)]
        origins = []
        for m,d in rows(tape.ORIGIN_COUNT,tape.ORIGINS,2):
            item = self.value(d)
            row = {"project":module(m)[0],"module":module(m)[1],"definition":item["id"],"revision":self.owners[m].revision,
                   "path":Where().at(*self.paths[d]).field}
            if item["kind"] == "function":
                row["blocks"] = [{"block":b["id"],"operations":[n["id"] for n in b["operations"]],
                                  "terminator":b["terminator"]["id"]} for b in item["body"]["blocks"]]
            origins.append(row)
        model = {"version":1,"status":"StructurallyValid","revision":revision,"root":root,"generation":generation,
                 "project":owner,"languageProfile":[self.value(mem[READER+11]),self.value(mem[READER+12])],
                 "targetProfile":self.value(mem[READER+13]),"schemaVersions":{
                     name:self.value(mem[READER+6+i]) for i,name in enumerate(("schema","cj1","operations","numeric","codecs"))},
                 "resolvedModules":order,"resolvedDefinitions":definitions,"importGraph":{"order":order,"edges":edges},
                 "exportIndex":exports,"originMap":origins,
                 "packages":[d.items[0] for d in sorted(self.documents,key=lambda d:d.revision)]}
        result=Result(revision,root,generation,owner,cj1.wire(model))
        if on_structural is not None:
            on_structural(model)
        return result
