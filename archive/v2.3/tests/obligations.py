"""Acceptance of the V2.3 business obligation across real native processes."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import zlib

from parallel_integrity import edit_field, records
from shop_service import APP, Shop, order
from stand import ENV, ROOT, native, require


def receipts(path):
    data = path.read_bytes()
    pos = 0
    result = []
    while pos < len(data):
        require(data[pos:pos + 4] == b"ARD1", "unknown ledger frame")
        length, inverse = struct.unpack_from(">II", data, pos + 4)
        payload = data[pos + 12:pos + 12 + length]
        checksum, = struct.unpack_from(">I", data, pos + 12 + length)
        require(length ^ inverse == 0xffffffff and zlib.crc32(payload) == checksum and
                data[pos + 16 + length:pos + 20 + length] == b"CMT1", "uncommitted or damaged receipt")
        result.append(json.loads(payload))
        pos += 20 + length
    return result


class BusinessShop(Shop):
    def obligations(self):
        return self.data("s-obligations", APP)

    def obligation(self, identity):
        found = [row for row in self.obligations() if row["order"] == identity]
        require(len(found) == 1, f"expected one obligation for {identity}: {found}")
        return found[0]

    def step_until(self, identity, phase):
        for _ in range(14):
            rows = [r for r in self.obligations() if r["order"] == identity]
            if rows and rows[0]["phase"] == phase:
                self.audit()
                return rows[0]
            self.run("s-pump", APP)
        raise AssertionError(f"expected {phase}: {self.obligations()}")

    def audit(self):
        return self.data("b-audit", APP)

    def snap(self):
        return {"state": self.status()["state"], "obligations": self.obligations(),
                "audit": self.audit(), "published": self.results(), "receipts": receipts(self.ledger),
                "replay": self.run("s-replay", APP)}

    def drain(self):
        self.run("s-drain", APP)
        self.audit()

    def reserve(self, identity, sku):
        serial = self.status()["watermarks"]["user"] + 1
        saved = self.submit(serial, order(identity, sku))
        require(saved["status"] == "accepted", saved)
        return self.step_until(identity, "queued")


def confirmed_refusal(shop):
    b = shop.reserve("high-price", "kit")
    require(shop.status()["state"]["stock"]["kit"] == 1, "reservation not visible")
    shop.drain()
    end = shop.snap()
    state = end["state"]
    require(state["stock"]["kit"] == 2 and state["orders"]["high-price"]["status"] == "declined", end)
    closed = shop.obligation("high-price")
    require(closed["phase"] == "compensated" and closed["external"]["status"] == "refused", closed)
    require(b["operation"] != b["compensation"] and len(b["compensation"]) == 64, b)
    require(len(end["receipts"]) == 1 and end["receipts"][0]["id"] == b["operation"], end)
    for command, identity in (("s-redeliver", b["operation"]), ("s-redeliver-comp", b["compensation"])):
        for _ in range(2):
            require(shop.data(command, APP, identity)["status"] == "duplicate", command)
    require(shop.snap() == end, "duplicate changed money, stock, historical results or attempts")
    print("PASS 01 02 08 09 definitive refusal, one release, durable result and compensation deduplication")
    return end


def before_send(shop, revoke):
    name = "revoked" if revoke else "cancelled"
    row = shop.reserve(name, "tea")
    require(shop.status()["state"]["stock"]["tea"] == 0, "reservation not committed")
    if revoke:
        shop.run("revoke", "R1", "payment")
    else:
        shop.run("s-cancel", APP, row["operation"])
    shop.drain()
    end = shop.snap()
    final = shop.obligation(name)
    require(end["state"]["stock"]["tea"] == 1 and end["state"]["orders"][name]["status"] == "cancelled"
            and not end["receipts"] and final["phase"] == "compensated", end)
    print("PASS", "10 revoked" if revoke else "03 cancelled", "after reservation, before external send")
    return end


def lost_reply(shop, revoke):
    name = "paid-no-reply"
    saved = shop.reserve(name, "cup")
    op = saved["operation"]
    wire = json.dumps({"id": op, "key": name, "value": "90", "code": "ok"}, separators=(",", ":")).encode()
    with shop.serving() as host:
        deadline = time.monotonic() + 18
        while time.monotonic() < deadline:
            tasks = shop.data("s-tasks", APP)
            if any(t["id"] == op and t["phase"] == "started" for t in tasks) and shop.ledger.stat().st_size == 20 + len(wire):
                break
            require(host.poll() is None, "service exited before payment")
            time.sleep(.02)
        else:
            raise AssertionError("host never reached committed payment preceding reply")
        denial = shop.data("s-cancel", APP, op)
        require(denial["status"] == "too-late", denial)
        if revoke:
            shop.run("revoke", "R1", "payment")
        host.kill()
        host.communicate(timeout=12)
        require(host.returncode != 0, "service was not interrupted")
    shop.drain()
    end = shop.snap()
    row = shop.obligation(name)
    phase, status = ("review", "review") if revoke else ("paid", "paid")
    require(row["phase"] == phase and end["state"]["orders"][name]["status"] == status
            and end["state"]["stock"]["cup"] == 3, end)
    require(len(end["receipts"]) == 1 and end["receipts"][0]["id"] == op, "duplicate or missing external effect")
    history = [entry for entry in end["published"] if entry["task"] == op]
    require(len(history) == 1 and history[0]["uncertain"] and
            history[0]["evidence"] == ("recovery" if revoke else "query"), history)
    print("PASS", "10 post-intent revocation: retained stock and review" if revoke else
          "04 05 post-intent cancellation denied, restarted host found original receipt through read-only query")
    return end


def missing(shop):
    row = shop.reserve("missing", "cup")
    shop.drain()
    end = shop.snap()
    require(shop.obligation("missing")["phase"] == "review" and end["state"]["stock"]["cup"] == 3 and
            end["state"]["orders"]["missing"]["status"] == "review" and not end["receipts"], end)
    require(any(r["task"] == row["operation"] and r["evidence"] == "query-absent" for r in end["published"]), end)
    shop.drain()
    require(shop.snap() == end, "unproved absence triggered retry or release")
    return end


def publication_error(shop):
    row = shop.reserve("publish-fault", "cup")
    pending = shop.step_until("publish-fault", "confirmed-pending")
    if not pending["history"]:
        shop.run("s-pump", APP)
        pending = shop.obligation("publish-fault")
    require(any(a.get("error") == "reject:publication-fault" for a in pending["history"]), pending)
    require(pending["external"]["status"] == "success" and shop.status()["state"]["stock"]["cup"] == 3, pending)
    original = shop.ledger.read_bytes()
    shop.run("s-stop", APP)
    shop.run("s-resume", APP)
    shop.drain()
    end = shop.snap()
    require(shop.obligation("publish-fault")["phase"] == "paid" and
            end["state"]["orders"]["publish-fault"]["status"] == "paid" and
            end["state"]["stock"]["cup"] == 3 and end["state"]["notices"]["publish-fault"] == "paid", end)
    require(original == shop.ledger.read_bytes() and len(end["receipts"]) == 1 and
            end["receipts"][0]["id"] == row["operation"], "repair changed the external ledger")
    print("PASS 06 durable confirmation survived failed publication; repair did not dispatch again")
    return end


def crash_in_release(shop, boundary):
    name = "release-fault"
    shop.reserve(name, "kit")
    first = shop.step_until(name, "compensation-pending")
    if not first["history"]:
        shop.run("s-pump", APP)
        first = shop.obligation(name)
    require(first["phase"] == "compensation-pending" and any(a.get("error") for a in first["history"]), first)
    require(shop.status()["state"]["stock"]["kit"] == 1, "failed release changed stock")
    shop.audit()
    saved = shop.ledger.read_bytes()
    env = dict(ENV, AURA_CRASH=boundary)
    result = subprocess.run([shop.exe, shop.path, "s-pump", APP], env=env, capture_output=True, timeout=15)
    require(result.returncode == (81 if boundary == "before" else 82), result)
    at_restart = shop.obligation(name)
    expected = "compensated" if boundary == "after" else "compensation-pending"
    require(at_restart["phase"] == expected, (boundary, at_restart))
    shop.audit()
    shop.drain()
    end = shop.snap()
    final = shop.obligation(name)
    require(final["phase"] == "compensated" and end["state"]["stock"]["kit"] == 2 and
            end["state"]["orders"][name]["status"] == "declined" and shop.ledger.read_bytes() == saved, end)
    print(f"PASS 07 11 12 process exit {result.returncode} {boundary} replacement during release; final balance restored")
    return end


def bounded(shop, name):
    shop.reserve(name, "kit")
    shop.drain()
    end = shop.snap()
    require(shop.obligation(name)["phase"] == "owner-required" and end["state"]["stock"]["kit"] == 1, end)
    shop.drain()
    require(shop.snap() == end, "automatic retries continued after boundary")
    return end


def mixed(shop, image):
    for seq, (name, sku) in enumerate((("normal", "tea"), ("unavailable", "tea"), ("release-fault", "kit")), 1):
        require(shop.submit(seq, order(name, sku))["status"] == "accepted", name)
    shop.drain()
    shop.submit(4, order("publish-fault", "cup"))
    shop.drain()
    state = shop.status()["state"]
    require(state["stock"] == {"cup":3,"kit":2,"tea":0} and
            {k:v["status"] for k,v in state["orders"].items()} ==
            {"normal":"paid","unavailable":"sold-out","release-fault":"declined","publish-fault":"paid"}, state)
    expected = shop.snap()
    offline = shop.work / "offline"
    shop.run("export-offline", offline)
    shop.ledger.unlink()
    require(native(shop.exe, offline, "s-replay", APP) == expected["replay"] and
            json.loads(native(shop.exe, offline, "b-audit", APP)) == expected["audit"], "offline audit/replay diverged")
    original = (offline / "project.aura").read_bytes()
    if image:
        image.mkdir(parents=True, exist_ok=True)
        (image / "project.aura").write_bytes(original)
    # Recalculate the frame CRC deliberately. Each checker must detect an actual business discrepancy.
    parsed = records(original)
    revised = dict(state["stock"], kit=1)
    tampered = edit_field(original, parsed, "live/shop/state", "stock", revised)
    (offline / "project.aura").write_bytes(tampered)
    native(shop.exe, offline, "b-audit", APP, code=1)
    native(shop.exe, offline, "s-replay", APP, code=1)
    print("PASS 13 14 multiple orders balance, portable offline replay and independent detection of altered stock")
    return expected


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    for name in ("pay", "stall", "before"):
        cli.add_argument(name, type=Path, nargs="?")
    cli.add_argument("--model", type=Path, default=ROOT / "demo/shop23-faults.json")
    cli.add_argument("--report", type=Path)
    cli.add_argument("--image", type=Path)
    args = cli.parse_args()
    exe = args.exe.resolve(strict=True)
    model = json.loads(args.model.read_bytes())
    def worker(arg, directory, name):
        return (arg or exe.parent / directory / (name + exe.suffix)).resolve(strict=True)
    pay = worker(args.pay, "adapters", "aura-payment")
    stall = worker(args.stall, "fixtures", "aura-payment-stall")
    before = worker(args.before, "fixtures", "aura-payment-before")
    with tempfile.TemporaryDirectory(prefix="aura23-obligations-") as directory:
        def case(name, fn, adapter=pay):
            shop = BusinessShop(exe, Path(directory) / name, adapter, model, timeout=8500)
            return fn(shop)
        results = {
            "refusal":case("refusal", confirmed_refusal),
            "cancel":case("cancel", lambda p: before_send(p, False)),
            "revoke":case("revoke", lambda p: before_send(p, True)),
            "lost":case("lost", lambda p: lost_reply(p, False), stall),
            "lost-revoked":case("lost-revoked", lambda p: lost_reply(p, True), stall),
            "absent":case("absent", missing, before),
            "repair":case("repair", publication_error),
            "before-commit":case("before-commit", lambda p: crash_in_release(p, "before")),
            "after-commit":case("after-commit", lambda p: crash_in_release(p, "after")),
            "exhausted":case("exhausted", lambda p: bounded(p, "release-always-fault")),
            "unknown-release":case("unknown-release", lambda p: bounded(p, "release-unknown")),
            "mixed":case("mixed", lambda p: mixed(p, args.image)),
        }
    encoded = (json.dumps(results, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    if args.report:
        args.report.write_bytes(encoded)
    print(f"business-scenarios={len(results)} bytes={len(encoded)} SHA-256={hashlib.sha256(encoded).hexdigest()}")


if __name__ == "__main__":
    main()
