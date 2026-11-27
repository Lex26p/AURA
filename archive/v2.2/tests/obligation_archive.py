"""Verify archive boundaries and progress beside unsettled obligations on a native AURA build."""
import argparse
import json
import platform
import tempfile
from pathlib import Path

from shop_service import APP, Shop, order
from stand import ROOT, require, sha


def expect_blocked(shop, archive):
    shop.run("s-stop", APP)
    result = shop.run("s-rotate", APP, archive, code=1)
    require("unresolved obligation blocks archival" in result, result)
    require(not (archive / "project.aura").exists(), "unexpected archive after rejected rotation")
    return shop.run("s-replay", APP)


def verify(exe, work):
    payment = exe.parent / "adapters" / ("aura-payment" + exe.suffix)
    absent = exe.parent / "fixtures" / ("aura-payment-before" + exe.suffix)
    shop_model = json.loads((ROOT / "demo/shop22.json").read_bytes())
    fault_model = json.loads((ROOT / "demo/shop22-faults.json").read_bytes())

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
    print("PASS unknown payment retained its unit; rotation rejected before archive creation")
    print(expect_blocked(review, work / "review-archive"))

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
    print(expect_blocked(held, work / "owner-archive"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    exe = parser.parse_args().exe.resolve(strict=True)
    print(f"platform={platform.system()} {platform.machine()} core-sha256={sha(exe)}")
    with tempfile.TemporaryDirectory(prefix="aura22-archive-") as temporary:
        verify(exe, Path(temporary))
