"""Immutable MIR/1 handoff, bounded detached files and diagnostic convention."""
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from w1.wire import Failure, Where, bound_tokens, cj1
from w3.wire import MAX_BYTES, Problem, bounded_tree, same, snapshot

FORMAT = "AURA.MIR/1"
BACKEND = "aura.amd64/1"
DEFAULT_BUDGET = 250_000


def mir_hash(model):
    payload = cj1.wire({k:v for k,v in model.items() if k != "mirHash"})
    return "sha256:" + hashlib.sha256(b"aura:mir:1\0" + payload).hexdigest()


def machine_integer(token):
    # The wire includes signed frame displacements and unsigned 64-bit immediates.
    if len(token) > 20:
        raise ValueError("MachineIntegerRange")
    value = int(token)
    if not -(1 << 63) <= value < (1 << 64):
        raise ValueError("MachineIntegerRange")
    return value


def read_mir(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw)>MAX_BYTES:
        raise Problem("ResourceLimit","MIR file byte limit")
    try:
        bound_tokens(raw, Where())
        obj = json.loads(raw.decode("utf8"), object_pairs_hook=cj1.object_pairs,
                         parse_float=cj1.bad_number, parse_constant=cj1.bad_number,
                         parse_int=machine_integer)
        if type(obj) is not dict or cj1.wire(obj)!=raw:
            raise Problem("InvalidMIR","canonical MIR/1 UTF-8 object required")
        return obj
    except (ValueError, UnicodeError) as exc:
        raise Problem("InvalidMIR","invalid MIR/1 wire",actual=str(exc)) from exc


@dataclass(frozen=True,slots=True)
class MachineResult:
    revision: str
    root: str
    oir_hash: str
    mir_hash: str
    _payload: bytes

    def export_result(self):
        return self._payload

    def model(self):
        return json.loads(self._payload)


ERRORS = (Problem, Failure, KeyError, ValueError, TypeError, IndexError, AttributeError,
          OverflowError, RecursionError, StopIteration, OSError)


def problem(exc):
    if isinstance(exc,Problem):
        return exc
    if isinstance(exc,Failure):
        d=exc.item
        return Problem(d["code"],d["rule"],d["field"],d["expected"],d["actual"])
    if isinstance(exc,RecursionError):
        return Problem("ResourceLimit","bounded artifact nesting")
    if isinstance(exc,OSError):
        return Problem("InvalidEvidence","unavailable file or validation tool",actual=str(exc))
    return Problem("InvalidMIR","malformed machine or operational artifact",actual=str(exc))
