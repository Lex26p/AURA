"""Tamper with individual public V2.3 records, repair the CRC and verify independent rejection."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

from late_cases import LateShop, keys
from parallel_integrity import edit_field, records
from shop_service import APP
from stand import ENV, ROOT, native, require


def change(image, key, field, transform):
    parsed = records(image)
    begin, end = parsed[1][key]
    value = json.loads(parsed[0][begin:end])
    replaced = transform(value[field])
    return edit_field(image, parsed, key, field, replaced)


def trials(exe, delayed, folder):
    private, public = keys(exe, folder)
    shop = LateShop(exe, folder / "live", delayed, ROOT / "demo/shop23.json", public)
    held = shop.create(1, "A", "cup")
    loss = shop.create(2, "B", "tea")
    stock = shop.status()["state"]["stock"]
    crashed = subprocess.run([exe, shop.path, "b-query", APP, held, "first"],
                             env=dict(ENV, AURA_EFFECT_CRASH="late-started"), capture_output=True, timeout=20)
    require(crashed.returncode == 87, "expected crash immediately after durable dispatch start")
    require(shop.data("b-pending", APP)["starts"] == 1, "missing durable pending read")
    shop.data("b-audit", APP)
    pending = folder / "pending-export"
    shop.run("export-offline", pending)
    pending_image = (pending / "project.aura").read_bytes()
    shop.query_as(held, "first", "absent")
    shop.query_as(held, "wrong", "wrong-amount", "wrong-amount")
    shop.apply(shop.decision(private, held, "attach", "evidence"))
    shop.apply(shop.decision(private, loss, "write-off", "writeoff"))
    require(shop.status()["state"]["stock"] == stock, "reference has different stock")
    shop.run("s-stop", APP)
    archive = folder / "genesis"
    shop.run("s-rotate", APP, archive)
    tip = folder / "tip"
    shop.run("export-offline", tip)
    baseline = (archive / "project.aura").read_bytes()
    native(exe, archive, "b-audit", APP)
    native(exe, archive, "s-replay", APP)
    native(exe, tip, "s-chain", APP, archive)
    edits = folder / "edited"
    edits.mkdir()
    record = "live/" + APP + "/late/"

    def rejection(image, command, why, expected):
        (edits / "project.aura").write_bytes(image)
        diagnosis = native(exe, edits, *command, code=1)
        require(expected in diagnosis, f"{why}: unexpected diagnostic: {diagnosis}")
        print("PASS " + why + " -- " + diagnosis.splitlines()[-1])

    def row(index, field, transform):
        return change(baseline, record + str(index), field, transform)

    def nested(command, *path, value):
        item = command
        for key in path[:-1]:
            item = item[key]
        item[path[-1]] = value
        return command

    audit = ("b-audit", APP)
    replay = ("s-replay", APP)
    pending_key = "live/" + APP + "/receiptPending"
    rejection(change(pending_image, pending_key, "starts", lambda _: 33), audit,
              "out-of-budget durable dispatch count", "invalid pending receipt dispatch")
    rejection(change(pending_image, pending_key, "operation", lambda _: "0" * 64), audit,
              "durable dispatch without an open obligation", "resolution audit: missing")
    invalid_reply = row(0, "command", lambda c: nested(c, "evidence", "manifestHash", value="0"*64))
    rejection(invalid_reply, audit, "unregistered supplier attestation", "no matching original authority")
    substituted = row(1, "command", lambda c: nested(c, "evidence", "reply", "id", value=loss))
    rejection(substituted, audit, "mismatched operation for the recorded amount decision", "local accounting disagree")
    duplicate = row(1, "command", lambda c: nested(c, "id", value="first"))
    rejection(duplicate, audit, "duplicate receipt-attempt ID", "duplicate applied resolution command")
    rejection(duplicate, replay, "deterministic replay of a duplicate attempt", "completed or duplicate request")
    swapped = row(2, "command", lambda c: nested(c, "actor", value="another-owner"))
    rejection(swapped, audit, "substituted owner identity", "owner: decision context")
    rationale = row(2, "command", lambda c: nested(c, "reason", value="different rationale"))
    rejection(rationale, audit, "altered signed rationale", "owner: invalid signature")
    rejection(rationale, replay, "deterministic replay of a forged owner decision", "owner: invalid signature")
    wrong_finance = row(3, "financial", lambda _: "refused")
    rejection(wrong_finance, audit, "external refusal manufactured by internal loss", "local accounting disagree")
    double_release = row(3, "stockDelta", lambda _: 1)
    rejection(double_release, audit, "inventory credit without compensation", "local accounting disagree")
    tip_image = (tip / "project.aura").read_bytes()
    parsed = records(tip_image)
    key = "live/" + APP + "/baseCases"
    begin, end = parsed[1][key]
    held_cases = json.loads(parsed[0][begin:end])
    require(set(held_cases) == {held}, "missing reference held case")
    # Replace the complete mapping by an empty object. The store still has a valid CRC.
    body = parsed[0][:begin-4] + struct.pack(">I", 2) + b"{}" + parsed[0][end:]
    missing = tip_image[:8] + struct.pack(">II", len(body), zlib.crc32(body)) + body
    rejection(missing, audit, "unresolved obligation omitted from checkpoint", "missing or spurious carried reservation")
    rejection(missing, ("s-chain", APP, archive), "archive link that omits an active obligation", "checkpoint fingerprint mismatch")
    incomplete = change(tip_image, key, held, lambda c: {**c, "history": c["history"][:-1]})
    rejection(incomplete, ("s-chain", APP, archive), "archive link that omits prior signed evidence", "checkpoint fingerprint mismatch")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    cli.add_argument("delayed", type=Path, nargs="?")
    args = cli.parse_args()
    exe = args.exe.resolve(strict=True)
    delayed = (args.delayed or exe.parent/"fixtures"/("aura-payment-delayed"+exe.suffix)).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura23-integrity-") as tmp:
        trials(exe, delayed, Path(tmp))


if __name__ == "__main__":
    main()
