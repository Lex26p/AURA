"""Feed checked facts about one R4 loan obligation to the Core0 memory unit."""
from pathlib import Path
import subprocess

from frontend import Diagnostic
from wire import FRAME

STAGE = ("borrow", "frontend")
STATES = {"active":0, "suspended":1, "ended":2}
MODES = {"read":0, "shared":0, "mut":1, "exclusive":1}
ERRORS = {
    1: ("InvalidSliceRange", "the start exceeds the exclusive end"),
    2: ("Bounds", "the range, midpoint or element is outside its parent"),
    3: ("BoundOverflow", "boundary arithmetic does not fit U32"),
    4: ("BorrowConflict", "the ranges may overlap and at least one access is exclusive"),
    5: ("UseAfterEnd", "the loan has already ended"),
    6: ("SuspendedBorrow", "the original right is suspended until all children end"),
    7: ("ImmutableWrite", "write or split requires exclusive access"),
    8: ("UnfinishedDerivedBorrow", "at least one derived loan is still live"),
    9: ("UnfinishedBorrow", "a local loan remains live on this exit"),
    10: ("EscapingBorrow", "a synchronous loan cannot escape its owner's region"),
    11: ("ResourceLimit", "the memory analysis frame has capacity for 680 simultaneous loans"),
    12: ("InvalidBorrowOperation", "the compiler received an unknown memory obligation"),
    13: ("ElementTypeMismatch", "the element type is incompatible"),
}


def reject(code, detail):
    name, reason = ERRORS[code]
    raise Diagnostic(name, {**detail, "reason":reason}, *STAGE)


def optional_word(value, detail):
    if value is None:
        return 0,0
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        reject(3,detail)
    return value,1


def count(values):
    return values if type(values) is int else len(values)


class BorrowEngine:
    def __init__(self, image):
        self.image = Path(image).resolve()

    def _decide(self, opcode, data, detail, rows=(), ids=()):
        words = [0]*4096
        words[:1+len(data)] = [opcode,*data]
        for i,row in enumerate(rows):
            base = 16 + i*6
            words[base:base+6] = row
        run = subprocess.run([self.image,"--borrow"], input=FRAME.pack(*words),
                             capture_output=True, timeout=30)
        if len(run.stdout)!=FRAME.size or run.stderr:
            raise RuntimeError(f"native borrow transport failure, exit {run.returncode}")
        result = FRAME.unpack(run.stdout)
        if tuple(words[:8])!=result[:8]:
            raise RuntimeError("native borrow response refers to a different obligation")
        if run.returncode==0 and result[8]==0 and result[10]==1:
            return result[11] if result[12] else None
        if run.returncode!=1 or result[8] not in ERRORS or result[10]:
            raise RuntimeError("invalid native borrow verdict")
        detail = dict(detail)
        if result[8]==4:
            if not 1 <= result[9] <= len(ids):
                raise RuntimeError("invalid competing loan in native response")
            detail["conflictLoan"] = ids[result[9]-1]
        reject(result[8],detail)

    def bounds(self, start, end, length, detail):
        a,ka = optional_word(start,detail)
        b,kb = optional_word(end,detail)
        c,kc = optional_word(length,detail)
        return self._decide(1,[a,b,c,ka,kb,kc],detail)

    def index(self, index, length, detail):
        i,ki = optional_word(index,detail)
        n,kn = optional_word(length,detail)
        return self._decide(2,[i,n,0,ki,kn],detail)

    def add(self, left, right, detail):
        a,ka = optional_word(left,detail)
        b,kb = optional_word(right,detail)
        return self._decide(3,[a,b,0,ka,kb],detail)

    def conflict(self, region, start, end, mode, existing, detail):
        if len(existing)>680:
            reject(11,detail)
        a,ka = optional_word(start,detail)
        b,kb = optional_word(end,detail)
        regions, rows, ids = {region:1}, [], []
        for owner,lo,hi,access,loan_id in existing:
            x,kx = optional_word(lo,detail)
            y,ky = optional_word(hi,detail)
            rows.append([regions.setdefault(owner,len(regions)+1),MODES[access],x,y,kx,ky])
            ids.append(loan_id)
        self._decide(4,[1,a,b,MODES[mode],ka,kb,len(rows)],detail,rows,ids)

    def access(self, state, mode, write, detail):
        self._decide(5,[STATES[state],MODES[mode],int(write)],detail)

    def end(self, state, children, detail):
        self._decide(6,[STATES[state],count(children)],detail)

    def split(self, mode, state, mid, length, detail):
        m,km = optional_word(mid,detail)
        n,kn = optional_word(length,detail)
        return self._decide(7,[STATES[state],MODES[mode],m,n,km,kn],detail)

    def exit(self, live, detail):
        self._decide(8,[count(live)],detail)

    def escape(self, kind, detail):
        self._decide(9,[],{**detail, "destination":kind})

    def element(self, actual, expected, detail):
        # Assign distinct slots to distinct nominal element IDs before comparison.
        atoms = {actual:1}
        self._decide(10,[1,atoms.setdefault(expected,2)],{**detail,"actual":actual,"expected":expected})
