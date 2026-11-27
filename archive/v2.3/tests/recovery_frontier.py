"""Check native crash recovery and receipt admission at an unfinished ordinary local retry."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from late_cases import LateShop, keys, publish
from shop_service import APP, order
from stand import ENV, ROOT, require


def query_with_crash_gate(shop, operation, attempt):
    return subprocess.run([shop.exe, shop.path, "b-query", APP, operation, attempt],
                          env=dict(ENV, AURA_EFFECT_CRASH="late-started"),
                          capture_output=True, text=True, timeout=20)


def verify(exe, work, delayed):
    private, public = keys(exe, work)
    shop = LateShop(exe, work / "shop", delayed, ROOT / "demo/shop23-faults.json", public)
    held = shop.create(1, "waiting-for-receipt", "cup")
    interrupted = query_with_crash_gate(shop, held, "first-read")
    require(interrupted.returncode == 87 and shop.data("b-pending", APP)["starts"] == 1, interrupted)
    require(shop.submit(2, order("release-fault", "kit"))["status"] == "accepted", "ordinary admission blocked")
    shop.run("s-pump", APP)
    require(shop.data("b-pending", APP) is None and
            shop.case(held)["history"][-1]["classification"] == "interrupted", "orphan was not journalled")
    payment = next(row for row in shop.data("s-obligations", APP) if row["order"] == "release-fault")
    require(payment["phase"] == "queued", payment)
    shop.run("s-cancel", APP, payment["operation"])
    failed = next(row for row in shop.data("s-obligations", APP) if row["operation"] == payment["operation"])
    require(failed["phase"] == "compensation-pending" and failed["history"][0]["outcome"] == "error", failed)
    decision = shop.decision(private, held, "before-retry", "evidence")
    old = shop.case(held)
    denied = query_with_crash_gate(shop, held, "later")
    require(denied.returncode == 1 and "outstanding local recovery" in denied.stderr + denied.stdout,
            "a blocked query reached durable dispatch or did not check the retry frontier")
    require(shop.data("b-pending", APP) is None and shop.case(held) == old, "denial changed the case")
    require("outstanding local recovery" in shop.apply(decision, code=1), "owner crossed the same frontier")
    shop.run("s-drain", APP)
    require(shop.case(payment["operation"])["phase"] == "compensated", "ordinary retry could not finish")
    require(shop.apply(decision)["status"] == "recorded", "eligible owner command remained blocked")
    publish(shop.ledger, held)
    require(shop.query(held, "later")["phase"] == "paid", "query could not resume")
    require(shop.data("b-audit", APP)["stock"] == {"cup": 3, "kit": 2, "tea": 1}, "stock mismatch")
    print("PASS orphaned read retained; ordinary work completed its first publication")
    print("PASS ordinary failed release held its retry frontier; query rejected before dispatch and signed owner action preserved")
    print(shop.run("s-replay", APP))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("delayed", type=Path, nargs="?")
    args = cli.parse_args()
    exe = args.exe.resolve(strict=True)
    delayed = (args.delayed or exe.parent / "fixtures" / ("aura-payment-delayed" + exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura23-frontier-") as temporary:
        verify(exe, Path(temporary), delayed)
