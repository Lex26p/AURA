"""Exact single-node evaluation for the finite Core0 numeric profile."""
import operator

from w1.wire import OPS, Failure, Where

_MAX = {"u8": 255, "u32": 4294967295}
_COMPARISONS = {"eq": operator.eq, "ne": operator.ne, "lt": operator.lt,
                "le": operator.le, "gt": operator.gt, "ge": operator.ge}


def evaluate(op, args):
    """Evaluate one registered operation on typed, in-range unsigned payloads.

    Checked operations return the registered Result tag. Comparisons return Bool
    and widening returns U32. An Err is a language value with no host exception.
    """
    where = Where(field="/numeric")
    if not isinstance(op, str) or op not in OPS or op.split(".")[0] not in _MAX:
        raise Failure("UnknownRequiredOp", "type", where, "registered Core0 numeric OpID", None, op)
    width, action, *_ = op.split(".")
    maximum = _MAX[width]
    arity = len(OPS[op]["inputs"])
    if not isinstance(args, (list, tuple)) or len(args) != arity:
        raise Failure("TypeMismatch", "type", where, "numeric arity", arity)
    for i, value in enumerate(args):
        if type(value) is not int:
            raise Failure("TypeMismatch", "type", where.at(i), "unsigned integer operand", width, value)
        if value < 0 or value > maximum:
            raise Failure("LiteralOutOfRange", "type", where.at(i), "unsigned operand domain", maximum, value)

    left = args[0]
    if action == "widen":
        return left
    if action == "convert":
        return {"ok": left} if left <= _MAX["u8"] else {"err": "OutOfRange"}
    right = args[1]
    if action in _COMPARISONS:
        return _COMPARISONS[action](left, right)
    if action == "sub":
        return {"err": "Underflow"} if left < right else {"ok": left - right}
    if action == "add":
        return {"err": "Overflow"} if left > maximum - right else {"ok": left + right}
    if action == "mul":
        return {"err": "Overflow"} if right and left > maximum // right else {"ok": left * right}
    raise Failure("UnknownRequiredOp", "type", where, "registered numeric semantics", None, op)
