"""Canonical OIR/1 wire format and diagnostics at the public W3 boundary."""
import hashlib
import json
import os
from dataclasses import dataclass

from w1.wire import Failure, LIMIT, Where, bound_tokens, cj1

FORMAT = "AURA.OIR/1"
LOWERING = "Core0.SIR1-OIR1/1"
DEFAULT_BUDGET = 100_000
MAX_BYTES = LIMIT["maxClosureBytes"]


class Problem(Exception):
    def __init__(self, code, rule, field=None, expected=None, actual=None):
        super().__init__(code, rule)
        self.code = code
        self.rule = rule
        self.field = field
        self.expected = expected
        self.actual = actual
        self.at = Where()

    def report(self):
        context = self.at.at()
        context = Where(context.revision, context.module, context.definition, context.node,
                        self.field or context.field, context.route)
        report = Failure(self.code, "validation", context, self.rule,
                         self.expected, self.actual).report()
        if self.code in ("InvalidEvidence", "ResourceLimit"):
            report["status"] = "Unknown"
        return report


def same(actual, expected, rule, field=None, code="LoweringMismatch"):
    if cj1.wire(actual) != cj1.wire(expected):
        raise Problem(code, rule, field, expected, actual)


def oir_hash(oir):
    fields = {key: value for key, value in oir.items() if key != "oirHash"}
    encoded = cj1.wire(fields)
    return "sha256:" + hashlib.sha256(b"aura:oir:1\0" + encoded).hexdigest()


def bounded_tree(value, budget):
    """Enforce transport limits on in-process objects before recursive codecs."""
    if type(budget) is not int or budget <= 0:
        raise Problem("ResourceLimit", "positive OIR analysis budget", "/budget")
    stack = [(iter((value,)), 0)]
    remaining = MAX_BYTES
    while stack:
        children, depth = stack[-1]
        try:
            item = next(children)
        except StopIteration:
            stack.pop()
            continue
        remaining -= 1
        if type(item) in (dict, list):
            if depth >= LIMIT["maxDepth"] or len(item) > LIMIT["maxCollectionItems"]:
                raise Problem("ResourceLimit", "OIR nesting or collection budget")
            if type(item) is dict:
                for key in item:
                    if type(key) is not str:
                        raise Problem("InvalidOIR", "string field names required")
                    if len(key) > LIMIT["maxStringBytes"]:
                        raise Problem("ResourceLimit", "field name length")
                    remaining -= len(key.encode("utf8"))
            stack.append((iter(item.values() if type(item) is dict else item), depth + 1))
        elif type(item) is str:
            if len(item) > LIMIT["maxStringBytes"]:
                raise Problem("ResourceLimit", "OIR string byte limit")
            size = len(item.encode("utf8"))
            if size > LIMIT["maxStringBytes"]:
                raise Problem("ResourceLimit", "OIR string byte limit")
            remaining -= size
        elif type(item) is int:
            if item.bit_length() > 64:
                raise Problem("ResourceLimit", "OIR integer width")
        elif item is not None and type(item) is not bool:
            raise Problem("InvalidOIR", "unsupported value in wire representation")
        if remaining < 0:
            raise Problem("ResourceLimit", "OIR object exceeds wire budget")


def snapshot(value, budget):
    """Detach a caller-owned mutable object before attesting its digest or graph."""
    bounded_tree(value, budget)
    try:
        raw = cj1.wire(value)
    except RuntimeError as exc:
        raise Problem("SnapshotMismatch", "input changed while acquiring a snapshot") from exc
    if len(raw) > MAX_BYTES:
        raise Problem("ResourceLimit", "detached artifact exceeds byte budget")
    return json.loads(raw)


def read_oir(path):
    with open(path, "rb") as stream:
        if os.fstat(stream.fileno()).st_size > MAX_BYTES:
            raise Problem("ResourceLimit", "OIR input exceeds byte limit")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise Problem("ResourceLimit", "OIR input exceeds byte limit")
    try:
        bound_tokens(raw, Where())
        value = json.loads(raw.decode("utf8"), object_pairs_hook=cj1.object_pairs,
                           parse_int=cj1.integer, parse_float=cj1.bad_number,
                           parse_constant=cj1.bad_number)
        if not isinstance(value, dict) or cj1.wire(value) != raw:
            raise Problem("InvalidOIR", "canonical UTF-8 OIR/1 object required")
        return value
    except Failure as exc:
        raise Problem(exc.item["code"], exc.item["rule"]) from exc
    except (ValueError, RecursionError) as exc:
        raise Problem("InvalidOIR", "cannot decode canonical OIR", actual=str(exc)) from exc


@dataclass(frozen=True, slots=True)
class OperationalResult:
    revision: str
    root: str
    sir_hash: str
    oir_hash: str
    _payload: bytes

    def model(self):
        return json.loads(self._payload)

    def export_result(self):
        return self._payload
