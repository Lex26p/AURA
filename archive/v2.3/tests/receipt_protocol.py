"""Exercise the separate read-only receipt operation against the native payment processes."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

from worker_protocol import HELLO, STOP, ROOT, frame, require, transact

sys.path.insert(0, str(ROOT / "demo"))
from release_receipt import publish, read_frames


def exercise(ordinary, delayed, folder):
    manifest = json.loads((ROOT / "demo/pay-manifest.json").read_bytes())
    resource = folder / "provider.bin"
    resource.touch()
    request = {"order": "invoice-A", "amount": 90}
    payment = "a" * 64

    def send(worker, kind, req, op, attempt=None, code=0):
        call = {"kind": kind, "operation": "charge", "request": req, "id": op, "scope": {"maxBytes": 4096}}
        if attempt is not None:
            call["attempt"] = attempt
        wire = frame(HELLO) + frame(call) + frame(STOP)
        messages = transact(worker, manifest, resource, "charge", req, op, kind != "call", code, wire)
        require(messages[0]["descriptor"] == manifest, "unexpected provider identity")
        if code:
            require(len(messages) == 1, "unexpected reply to lost call")
            return None
        require(len(messages) == 3 and messages[2] == {"kind": "bye"}, "incomplete session")
        return messages[1]

    def read(worker, req, op, attempt):
        before = resource.read_bytes()
        result = send(worker, "receipt-query", req, op, attempt)
        require(resource.read_bytes() == before, "read operation modified the ledger")
        require(set(result) == {"kind", "id", "attempt", "adapter", "operation", "status", "result"}, result)
        return result

    send(delayed, "call", request, payment, code=86)
    require(send(delayed, "query", request, payment)["status"] == "absent", "premature ordinary receipt")
    require(read(delayed, request, payment, "lookup1")["status"] == "absent", "premature late receipt")
    _, initial, _ = read_frames(resource.read_bytes())
    require(len(initial) == 1 and initial[payment]["key"] == request["order"], "missing actual charge")
    try:
        publish(resource, "f" * 64)
    except ValueError:
        pass
    else:
        raise AssertionError("published a nonexistent charge")
    for mode, field, expected in (("wrong-amount", "amount", 91), ("wrong-order", "order", "invoice-A-other"),
                                  ("wrong-operation", "id", "0" * 64), ("wrong-source", "adapter", "another-provider"),
                                  ("wrong-method", "operation", "other"), ("wrong-attempt", "attempt", "check-other")):
        status = publish(resource, payment, mode)
        require(status["status"] == "published", status)
        bad = read(delayed, request, payment, "check")
        actual = bad["result"][field] if field in ("order", "amount") else bad[field]
        require(actual == expected, (mode, bad))
    publish(resource, payment, "visible")
    stable = resource.read_bytes()
    require(publish(resource, payment, "visible")["status"] == "duplicate" and resource.read_bytes() == stable,
            "duplicate publication touched the ledger")
    paid = read(delayed, {"order":"erroneous", "amount":1234}, payment, "late8")
    require(paid == {"kind":"receipt", "id":payment, "attempt":"late8", "adapter":"pay-v1", "operation":"charge",
                     "status":"success", "result":{"code":"ok", **request}}, "used suggested terms instead of provider receipt")
    denied = {"order":"expensive", "amount":1200}
    op2 = "b"*64
    send(delayed, "call", denied, op2, code=86)
    publish(resource, op2)
    refusal = read(delayed, request, op2, "lookup-9")
    require(refusal["status"] == "refused" and refusal["result"] == {"code":"declined", **denied}, refusal)
    regular = read(ordinary, request, op2, "ordinary")
    require(regular["result"] == refusal["result"], regular)
    _, final, _ = read_frames(resource.read_bytes())
    business = {k:v for k,v in final.items() if not v["key"].startswith("AURA23/visibility/")}
    require(set(business) == {payment, op2}, "duplicate payment in provider ledger")
    print("PASS native provider: delayed success and final refusal identify the original operation, order and amount")
    print("PASS six mismatched evidence presentations, no receipt before publication, no new charge on lookup")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ordinary", type=Path)
    parser.add_argument("delayed", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura23-receipt-wire-") as folder:
        exercise(args.ordinary.resolve(strict=True), args.delayed.resolve(strict=True), Path(folder))
