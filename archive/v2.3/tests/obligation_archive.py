"""Verify archive boundaries and progress beside unsettled obligations on a native AURA build."""
import argparse
import json
import platform
import tempfile
from pathlib import Path

from shop_service import APP, Shop, order
from stand import ROOT, require, sha


def verify_open_transfer(shop, archive):
    cases_before = {row["operation"]: shop.data("b-case", APP, row["operation"])
                    for row in shop.data("s-obligations", APP) if row["phase"] in ("review", "owner-required")}
    require(cases_before, "test expected an open obligation")
    state = shop.status()["state"]
    shop.run("s-stop", APP)
    shop.run("s-rotate", APP, archive)
    after = shop.data("s-obligations", APP)
    require({row["operation"] for row in after} == set(cases_before), "open set changed across rotation")
    for operation, before in cases_before.items():
        require(shop.data("b-case", APP, operation) == before, "carried origin, financial fact or history changed")
    require(shop.status()["state"] == state, "rotation changed domain state")
    return shop.run("s-chain", APP, archive)


def verify(exe, work, payment, absent):
    shop_model = json.loads((ROOT / "demo/shop23.json").read_bytes())
    fault_model = json.loads((ROOT / "demo/shop23-faults.json").read_bytes())

    closed = Shop(exe, work / "closed", payment, shop_model)
    for serial, payload in enumerate((order("a"), order("k", "kit")), 1):
        closed.submit(serial, payload)
        closed.run("s-drain", APP)
    audit = closed.data("b-audit", APP)
    require(audit["paid"] == audit["compensated"] == 1 and audit["stock"]["kit"] == 2, audit)
    closed.submit(1, "a", entry="archive", source="component")
    closed.run("s-drain", APP)
    closed.run("s-stop", APP)
    archived = work / "closed-archive"
    snapshot = closed.data("s-status", APP)
    require(closed.data("s-rotate", APP, archived)["segment"] == 2, "new segment missing")
    after = closed.data("s-status", APP)
    require(after["state"] == snapshot["state"] and after["watermarks"] == snapshot["watermarks"],
            "rotation changed state or source positions")
    require(closed.data("b-audit", APP)["operations"] == 0, "closed operations copied into new segment")
    chain = closed.run("s-chain", APP, archived)
    require(chain.startswith("match segments=2 "), chain)
    print("PASS paid and compensated obligations archived; state and watermarks preserved")
    print(chain)

    review = Shop(exe, work / "review", absent, shop_model)
    review.submit(1, order("unanswered"))
    review.run("s-drain", APP)
    audit = review.data("b-audit", APP)
    require(audit["review"] == 1 and audit["stock"]["cup"] == 3, audit)
    print("PASS unknown payment retained its unit; review survives transfer and replay")
    print(verify_open_transfer(review, work / "review-archive"))

    held = Shop(exe, work / "owner", payment, fault_model)
    for serial, identity in enumerate(("release-unknown", "release-always-fault"), 1):
        held.submit(serial, order(identity, "kit"))
        held.run("s-drain", APP)
        row = held.data("s-obligations", APP)[-1]
        require(row["phase"] == "owner-required" and len(row["history"]) == serial, row)
        expected = "unknown" if serial == 1 else "error"
        require(row["history"][-1]["outcome"] == expected, row)
        prior = held.run("s-obligations", APP)
        held.run("s-redeliver-comp", APP, row["compensation"])
        held.run("s-drain", APP)
        require(held.run("s-obligations", APP) == prior, "duplicate changed the recorded attempts")
    held.submit(3, order("independent"))
    held.run("s-drain", APP)
    audit = held.data("b-audit", APP)
    require(audit["ownerRequired"] == 2 and audit["paid"] == 1 and audit["stock"]["kit"] == 0, audit)
    print("PASS two held kits; attempts 1 and 2 stayed bounded; independent cup order paid")
    print(verify_open_transfer(held, work / "owner-archive"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("payment", type=Path, nargs="?")
    parser.add_argument("absent", type=Path, nargs="?")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    payment = (args.payment or exe.parent / "adapters" / ("aura-payment" + exe.suffix)).resolve(strict=True)
    absent = (args.absent or exe.parent / "fixtures" / ("aura-payment-before" + exe.suffix)).resolve(strict=True)
    print(f"platform={platform.system()} {platform.machine()} core-sha256={sha(exe)}")
    with tempfile.TemporaryDirectory(prefix="aura23-archive-") as temporary:
        verify(exe, Path(temporary), payment, absent)
