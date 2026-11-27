"""Native acceptance of late receipts, signed owner actions and an open-case archive chain."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from shop_service import APP, Shop, order
from stand import ENV, ROOT, Project, native, require, save
sys.path.insert(0, str(ROOT / "demo"))
from release_receipt import publish


class LateShop(Shop):
    def __init__(self, exe, work, worker, model, public):
        Project.__init__(self, exe, work)
        self.run("new")
        self.register(worker, ROOT / "demo/pay-manifest.json", timeout=5000)
        self.run("init", model)
        self.run("deploy", "late-shop-demo")
        self.run("owner-bind", "warehouse-owner", public)
        self.ledger = work / "payments.bin"
        self.ledger.touch()
        self.grant("payment", self.ledger, write=True)
        self.run("s-start", APP, "R1")

    def create(self, serial, identity, sku):
        require(self.submit(serial, order(identity, sku))["status"] == "accepted", identity)
        self.run("s-drain", APP)
        matches = [r for r in self.data("s-obligations", APP) if r["order"] == identity]
        require(len(matches) == 1, matches)
        return matches[0]["operation"]

    def case(self, op):
        return self.data("b-case", APP, op)

    def query(self, op, attempt):
        before = self.ledger.read_bytes()
        out = self.data("b-query", APP, op, attempt)
        require(self.ledger.read_bytes() == before, "a read-side receipt query modified the provider ledger")
        return out

    def query_as(self, op, attempt, expected, mode=None):
        if mode:
            publish(self.ledger, op, mode)
        row = self.query(op, attempt)
        require(row["classification"] == expected and row["status"] == "recorded", row)
        self.data("b-audit", APP)
        return row

    def decision(self, private, op, identity, choice):
        draft = {"id":identity, "choice":choice, "reason":"Inventory review at the local shop",
                 "time":"2026-11-20T12:00:00Z", "materials":["case-file/" + identity]}
        return self.data("b-sign", APP, op, save(self.work / "draft.json", draft), private)

    def apply(self, signed, code=0):
        path = save(self.work / "signed.json", signed)
        if code:
            return self.run("b-apply", APP, path, code=code)
        return self.data("b-apply", APP, path)

    def summary(self):
        return {"audit":self.data("b-audit", APP), "orders":self.status()["state"],
                "replay":self.run("s-replay", APP)}


def keys(exe, folder):
    private, public = folder / "private.json", folder / "public.json"
    native(exe, "--owner-key", private, public)
    return private, public


def test_chain(shop, private, outsider, artifacts):
    original = {}
    for serial, (identity, sku) in enumerate((("A","cup"),("B","kit"),("C","tea"),("W","cup"),("S","cup")), 1):
        original[identity] = shop.create(serial, identity, sku)
    a, b, c, w, s = (original[k] for k in ("A","B","C","W","S"))
    for op in original.values():
        require(shop.case(op)["phase"] == "review" and shop.case(op)["financial"] == "unknown", op)
    stock = shop.status()["state"]["stock"]
    for mode in ("wrong-amount","wrong-operation","wrong-source","wrong-order","wrong-attempt"):
        row = shop.query_as(a, "reject-"+mode, mode, mode)
        require(row["financial"] == "unknown" and row["phase"] == "review", row)
    require(shop.status()["state"]["stock"] == stock, "uncorrelated reply moved stock")
    for start_number, (point, exit_code) in enumerate((("late-started",87),("late-read",88)),1):
        stopped=subprocess.run([shop.exe,shop.path,"b-query",APP,c,"interrupted-read"],env=dict(ENV,AURA_EFFECT_CRASH=point),
                               capture_output=True,timeout=20)
        require(stopped.returncode==exit_code, (point,stopped.returncode,stopped.stderr))
        pending=shop.data("b-pending",APP)
        require(pending["starts"]==start_number and pending["operation"]==c, pending)
        shop.data("b-audit",APP)
    require(shop.query_as(c, "empty", "absent")["phase"] == "review", c)
    history=shop.case(c)["history"]
    require(history[0]["classification"]=="interrupted" and history[0]["command"]["evidence"]["starts"]==2
            and shop.data("b-pending",APP) is None, history)
    print("PASS 03 04 05 06 absent and mismatched amount, payment ID, adapter, order and attempt retained the original reservation")

    success = shop.query_as(s, "confirmed", "success", "visible")
    refusal = shop.query_as(b, "definitive", "refused", "visible")
    require(success["phase"] == "paid" and refusal["phase"] == "compensated", (success, refusal))
    state = shop.status()["state"]
    require(state["orders"]["S"]["status"] == "paid" and state["orders"]["B"]["status"] == "declined" and
            state["notices"]["S"] == "paid" and state["stock"]["kit"] == 2, state)
    require(shop.query(b, "definitive")["status"] == "duplicate", "redelivered final refusal")
    require(shop.data("s-redeliver-comp", APP, shop.case(b)["compensation"])["status"] == "duplicate", "late release redelivery")
    require(shop.query(s, "confirmed")["status"] == "duplicate" and shop.status()["state"] == state,
            "repeated external confirmation or compensation changed state")
    print("PASS 01 02 13 14 successful and refused late receipts, one payment and one release")

    deny = shop.decision(private, c, "decline-to-close", "decline")
    forged = dict(deny, reason="substituted rationale")
    shop.apply(forged, code=1)
    shop.run("b-sign", APP, c, save(shop.work / "other-draft.json",
             {k:deny[k] for k in ("id","choice","reason","materials","time")}), outsider, code=1)
    shop.apply(dict(deny, operation=a), code=1)
    signed_stale = shop.decision(private, c, "stale-loss", "writeoff")
    require(shop.apply(deny)["phase"] == "review", "owner denial closed the case")
    require(shop.apply(deny)["status"] == "duplicate", "decision ID not idempotent")
    shop.apply(signed_stale, code=1)
    attachment = shop.decision(private, c, "support", "evidence")
    require(shop.apply(attachment)["financial"] == "unknown", "an attachment asserted an external fact")
    loss = shop.decision(private, w, "internal-loss", "writeoff")
    old_stock = shop.status()["state"]["stock"]
    sealed = save(shop.work / "signed.json", loss)
    crash = subprocess.run([shop.exe,shop.path,"b-apply",APP,sealed],env=dict(ENV,AURA_CRASH="before"),capture_output=True,timeout=15)
    require(crash.returncode==81 and shop.case(w)["phase"]=="review", "interrupted owner decision was partially published")
    settled = shop.apply(loss)
    require(settled["phase"] == "written-off" and settled["financial"] == "unknown" and
            shop.status()["state"]["stock"] == old_stock and shop.case(w)["history"][-1]["command"] == loss, settled)
    require(shop.apply(loss)["status"] == "duplicate", "duplicate writeoff")
    require(shop.status()["state"]["orders"]["W"]["status"] == "written-off", "accounting decision is missing")
    print("PASS 07 08 09 signed denial, evidence and loss retain the external fact; altered, wrong-key and stale decisions refused")

    before = {k:shop.case(op) for k,op in original.items()}
    shop.run("s-stop", APP)
    first = shop.work / "segment-1"
    shop.run("s-rotate", APP, first)
    shop.run("s-resume", APP)
    for op in (s, b, w):
        shop.run("b-case", APP, op, code=1)
    require(shop.case(a) == before["A"] and shop.case(c) == before["C"], "unresolved evidence lost during transfer")
    require(json.loads(native(shop.exe, first, "b-case", APP, w)) == before["W"], "closed accounting evidence not archived")
    # Restart a real coordinator and accept another order before the old receipt arrives.
    with shop.serving() as host:
        require(shop.submit(6, order("later", "cup"))["status"] == "accepted", "input after rotation")
        shop.drained(host)
        require(host.poll() is None, "new coordinator failed")
    shop.run("s-resume", APP)
    archive_input = save(shop.work / "close.json", "W")
    shop.run("s-submit", APP,"user","7","archive",archive_input)
    shop.run("s-drain",APP)
    require("W" not in shop.status()["state"]["orders"] and shop.status()["state"]["stock"]["cup"]==0, "final accounting entry could not be archived")
    still = shop.case(a)
    require(still["operation"] == a and still["originSegment"] == 1, still)
    late = shop.query_as(a, "after-rotation", "success", "visible")
    require(late["phase"] == "paid" and shop.case(a)["history"][-1]["segment"] == 2, late)
    shop.run("s-stop", APP)
    second = shop.work / "segment-2"
    shop.run("s-rotate", APP, second)
    require(shop.case(c)["history"] == before["C"]["history"], "owner's earlier denial or materials disappeared")
    tip = shop.work / "tip"
    shop.run("export-offline", tip)
    chain = native(shop.exe, tip, "s-chain", APP, first, second)
    require("segments=3" in chain, chain)
    native(shop.exe, tip, "s-chain", APP, second, first, code=1)
    summary = shop.summary()
    require(summary["orders"]["stock"] == {"cup":0,"kit":2,"tea":0} and
            summary["orders"]["orders"]["A"]["status"] == "paid" and summary["audit"]["review"] == 2, summary)
    if artifacts:
        for name, path in (("segment-1",first),("segment-2",second),("tip",tip)):
            dest = artifacts / name
            dest.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(path / "project.aura", dest / "project.aura")
    print("PASS 10 11 12 15 open evidence survives two rotations, new orders and native restart; old case closes using original receipt")
    return {"operations":original,"cases1":before,"afterRotation":json.loads(native(shop.exe, second, "b-case", APP, a)),
            "tip":summary,"chain":chain}


def retry_release(shop, private):
    op = shop.create(1, "needs-owner-retry", "kit")
    case = shop.case(op)
    require(case["phase"] == "owner-required" and case["financial"] == "refused" and
            len(case["originActions"]) == 2 and shop.status()["state"]["stock"]["kit"] == 1, case)
    shop.run("s-stop", APP)
    archive = shop.work / "retry-archive"
    shop.run("s-rotate", APP, archive)
    shop.run("s-resume", APP)
    decision = shop.decision(private, op, "release-one-extra", "retry-compensation")
    reply = shop.apply(decision)
    require(reply["phase"] == "compensated" and shop.status()["state"]["stock"]["kit"] == 2, reply)
    require(shop.apply(decision)["status"] == "duplicate" and
            shop.data("s-redeliver-comp", APP, case["compensation"])["status"] == "duplicate", "second application")
    require(shop.status()["state"]["stock"]["kit"] == 2, "owner retry released twice")
    return {"case":shop.case(op),"summary":shop.summary(),"chain":shop.run("s-chain", APP, archive)}


def revoked(shop):
    op = shop.create(1,"revoked-gen","cup")
    publish(shop.ledger, op)
    shop.run("revoke", "R1", "payment")
    q1 = shop.query_as(op,"no-current-grant","no-grant")
    shop.grant("payment",shop.ledger,write=True)
    q2 = shop.query_as(op,"reissued-generation","no-grant")
    require(q2["phase"] == "review" and shop.status()["state"]["stock"]["cup"] == 3, q2)
    return {"case":shop.case(op),"readAttempts":[q1,q2]}


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    cli.add_argument("delayed",type=Path,nargs="?")
    cli.add_argument("normal",type=Path,nargs="?")
    cli.add_argument("--key",type=Path,help="optional external test key shared for exact parity")
    cli.add_argument("--artifacts",type=Path)
    cli.add_argument("--report",type=Path)
    args=cli.parse_args()
    exe=args.exe.resolve(strict=True)
    delayed=(args.delayed or exe.parent/"fixtures"/("aura-payment-delayed"+exe.suffix)).resolve(strict=True)
    normal=(args.normal or exe.parent/"adapters"/("aura-payment"+exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura23-review-") as tmp:
        work=Path(tmp)
        if args.key:
            private=args.key.resolve(strict=True)
            public=save(work/"public.json",json.loads(native(exe,"--owner-public",private)))
        else:
            private,public=keys(exe,work)
        other=work/"other";other.mkdir();outsider,_=keys(exe,other)
        model=ROOT/"demo/shop23.json"
        result={"archive":test_chain(LateShop(exe,work/"live",delayed,model,public),private,outsider,args.artifacts),
                "bounded-release":retry_release(LateShop(exe,work/"retry",normal,ROOT/"demo/shop23-faults.json",public),private),
                "grant-revoked":revoked(LateShop(exe,work/"revoked",delayed,model,public))}
    raw=(json.dumps(result,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode()
    if args.report:
        args.report.write_bytes(raw)
    print(f"cases-report {len(raw)} bytes SHA-256 {hashlib.sha256(raw).hexdigest()}")


if __name__=="__main__":
    main()
