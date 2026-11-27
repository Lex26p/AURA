"""Run three complete archive cycles alongside a single unresolved shop reservation."""
import argparse
import tempfile
from pathlib import Path

from late_cases import LateShop, keys, publish
from shop_service import APP
from stand import ROOT, native, require


def verify(exe, work, fixture):
    _, public = keys(exe, work)
    shop = LateShop(exe, work / "store", fixture, ROOT / "demo/shop23.json", public)
    held = shop.create(1, "long-held", "cup")
    require(shop.query(held, "first")["classification"] == "absent", "expected missing initial evidence")
    origin = shop.case(held)
    segments = []
    serial = 1
    archive_serial = 0
    for segment in range(1, 4):
        for _ in range(6):
            serial += 1
            identity = f"independent-{serial}"
            op = shop.create(serial, identity, "kit")
            publish(shop.ledger, op)
            require(shop.query(op, "check")["phase"] == "compensated", "confirmed refusal must release kit")
            archive_serial += 1
            require(shop.submit(archive_serial, identity, entry="archive", source="component")["status"] == "accepted",
                    "could not archive the settled order")
            shop.run("s-drain", APP)
        state = shop.status()["state"]
        require(state["stock"] == {"cup": 3, "kit": 2, "tea": 1} and
                set(state["orders"]) == {"long-held"}, "unrelated completed orders consumed or released a held unit")
        require(shop.case(held) == origin, "new work rewrote the old case")
        shop.run("s-stop", APP)
        archive = work / f"segment-{segment}"
        shop.run("s-rotate", APP, archive)
        segments.append(archive)
        require(shop.case(held) == origin, "restart lost carried evidence")
        require(len(shop.data("s-obligations", APP)) == 1, "finished cases accumulated in active carry")
        shop.run("s-resume", APP)
        print(f"PASS segment {segment}: six independent orders compensated and archived; original reservation retained")
    publish(shop.ledger, held)
    result = shop.query(held, "confirmed-in-fourth")
    require(result["phase"] == "paid" and result["financial"] == "success", result)
    final = shop.case(held)
    require(final["originSegment"] == 1 and [e["segment"] for e in final["history"]] == [1, 4], final)
    require(shop.query(held, "confirmed-in-fourth")["status"] == "duplicate", "duplicate not suppressed")
    audit = shop.data("b-audit", APP)
    require(audit["paid"] == 1 and audit["review"] == 0 and audit["stock"]["cup"] == 3, audit)
    tip = work / "tip"
    shop.run("export-offline", tip)
    shop.ledger.unlink()
    result = native(exe, tip, "s-chain", APP, *segments)
    require("segments=4" in result, result)
    print("PASS paid the carried order from its original receipt; independent audit and offline replay")
    print(result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("delayed", type=Path, nargs="?")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    fixture = (args.delayed or exe.parent / "fixtures" / ("aura-payment-delayed" + exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura23-long-review-") as tmp:
        verify(exe, Path(tmp), fixture)
