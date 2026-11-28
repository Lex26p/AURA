"""Wide typed wire views used by the compiler's private Linux adapter."""
import ctypes
import mmap
from contextlib import ExitStack, contextmanager
from pathlib import Path

from native.frontend import capture, engine
from native.semantic import abi as dom
from native.stage1 import codec as small
from w5.support import ROOT, bounded, check, parse, sha


HERE=Path(__file__).resolve().parent


@contextmanager
def layout(work):
    profile=parse(bounded(HERE/"profile.json"))
    front,heap=profile["frontLayout"],profile["domLayout"]
    check((Path(work)/"arena").stat().st_size == 4*heap["WORDS"] and
          0 < front["WORDS"] <= heap["WORDS"] <= (1<<25),"ComponentIdentity","shared native arena dimensions")
    with ExitStack() as scope:
        def bind(module,name,value):
            before=getattr(module,name)
            setattr(module,name,value)
            scope.callback(setattr,module,name,before)
        # Engine and storage capture import selected constants by value.
        # The process owns these module bindings for the lifetime of one build.
        for module in (small.f,engine,capture):
            for field,value in front.items():
                if hasattr(module,field):
                    bind(module,field,value)
        for field in ("WORDS","MAX_HANDLE","INPUT_LIMIT","HBASE","PBASE","PLIMIT"):
            bind(dom,field,heap[field])
        tape=ctypes.c_uint32 * front["WORDS"]
        bind(engine,"Arena",tape)
        bind(small,"Arena",tape)
        bind(small,"FRONT_BYTES",ctypes.sizeof(tape))
        bind(small,"DOM",ctypes.c_uint32 * heap["WORDS"])
        for name in ("SIR_BUDGET","OIR_BUDGET","MIR_BUDGET"):
            bind(small,name,profile["phaseBudget"])
        yield profile


class Codec(small.Codec):
    def __init__(self, *args, profile, **kwargs):
        super().__init__(*args,**kwargs)
        try:
            files={"frontend":HERE/"frontend-tables.json","semantic":ROOT/"native/semantic/literals.json",
                   "backend":ROOT/"native/backend/literals.json"}
            tables={k:bounded(p) for k,p in files.items()}
            check(all(sha(v)==profile["tables"][k] for k,v in tables.items()),
                  "ComponentIdentity","wide native codec tables")
            front=parse(tables["frontend"])
            self.template=small.Arena()
            for slot,key in ((small.f.SCHEMA,"schema"),(small.f.VOCAB,"vocabulary")):
                self.template[slot:slot+len(front[key])]=front[key]
            self.proof_literals=[bytes.fromhex(x) for x in front["hashLiterals"]]
        except BaseException:
            self.close()
            raise

    def _init_dom(self, cls, literals, budget):
        # Punch a hole in the private, writable MAP_SHARED file. Both processes
        # subsequently see zeroes without touching every page of a 119 MB arena.
        try:
            self.mapping.madvise(mmap.MADV_REMOVE)
        except (AttributeError,OSError):
            ctypes.memset(self.dom_mem,0,ctypes.sizeof(small.DOM))
        value=cls.__new__(cls)
        value.mem=self.dom_mem
        value.mem[dom.NEXT],value.mem[dom.POOL],value.mem[dom.BUDGET]=1,dom.PBASE,budget
        value.mem[20:30]=[10**i for i in reversed(range(10))]
        value.strings={}
        value.locations={}
        value.node(dom.NIL)
        for expected,s in enumerate(literals,2):
            check(value.string(s)==expected,"ComponentIdentity","duplicate native codec literal")
        self._dom=value
        return value
