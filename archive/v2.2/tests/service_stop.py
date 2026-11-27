"""Stop a live coordinator with a committed external write and a second root still queued."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import tempfile
import time

from shop_service import APP, Shop, order
from stand import ROOT, require


def close_daemon(shop, process):
    require(shop.data("s-stop", APP)["status"] == "stopped", "owner stop not acknowledged")
    out, err = process.communicate(timeout=16)
    require(process.returncode == 0, f"coordinator did not exit cleanly: {out} {err}")


def run(exe, work):
    model = json.loads((ROOT / "demo/shop-r1.json").read_bytes())
    fixture = exe.parent / "fixtures" / ("aura-payment-stall" + exe.suffix)
    shop = Shop(exe, work, fixture, model, timeout=8000)
    first_key = "first"
    with shop.serving() as before:
        first = shop.submit(1, order(first_key, "tea"))
        require(first["status"] == "accepted", first)
        # A complete ARD1 frame is 20 framing bytes plus the canonical receipt.
        payload = {"id":"0" * 64, "key":first_key, "value":str(model["initial"]["prices"]["tea"]), "code":"ok"}
        expected_size = 20 + len(json.dumps(payload, separators=(",", ":")).encode())
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            tasks = shop.data("s-tasks", APP)
            started = [t for t in tasks if t["route"] == "charge" and t["phase"] == "started"]
            # Query file attributes only. The Windows writer still owns an exclusive handle.
            if started and shop.ledger.stat().st_size == expected_size:
                payment = started[0]["id"]
                break
            require(before.poll() is None, "coordinator exited before stop")
            time.sleep(.02)
        else:
            raise AssertionError("no physical commit seen while payment task was started")
        second = shop.submit(2, order("second", "tea"))
        require(second["status"] == "accepted", second)
        tasks = {t["id"]:t for t in shop.data("s-tasks", APP)}
        require(tasks[payment]["phase"] == "started" and tasks[second["task"]]["phase"] == "queued",
                "stop did not coincide with outstanding external write and pending second root")
        close_daemon(shop, before)

    status = shop.status()
    require(status["mode"] == "stopped" and status["roots"] == 2 and status["through"] == 2, status)
    saved = {t["id"]:t for t in shop.data("s-tasks", APP)}
    require(saved[payment]["uncertain"] and saved[second["task"]]["phase"] == "queued", "lost durable tail")
    original = shop.ledger.read_bytes()
    require(len(original) == expected_size and original.endswith(b"CMT1"), "missing complete receipt")

    shop.run("s-resume", APP)
    with shop.serving() as after:
        final = shop.drained(after)
        close_daemon(shop, after)
    require(final["state"]["orders"][first_key]["status"] == "paid" and
            final["state"]["orders"]["second"]["status"] == "sold-out", final["state"])
    rows = shop.results()
    recovered = [r for r in rows if r["task"] == payment]
    require(len(recovered) == 1 and recovered[0]["evidence"] == "query" and recovered[0]["status"] == "success",
            "original receipt was not consumed by read-only query")
    intervals = [x["kind"] for x in shop.data("s-trace", APP)["runs"] if x["task"] == payment]
    require(intervals == ["call", "query"] and original == shop.ledger.read_bytes(),
            "physical work did not consist of exactly one call and one read-only query")
    require(any(r["task"] == second["task"] and r["delivery"]["status"] == "ok" for r in rows),
            "second root was not published")
    replay = shop.run("s-replay", APP)
    require("published=5" in replay, replay)
    print(f"platform={platform.system()} {platform.machine()} core-sha256={hashlib.sha256(exe.read_bytes()).hexdigest()}")
    print(f"PASS 11 s-stop: pid={before.pid} exited {before.returncode}, first physical charge committed, second root queued")
    print(f"PASS 12 s-resume + new s-serve: pid={after.pid} exited {after.returncode}, roots=0, pending=0, first=paid, second=sold-out")
    print(f"payment={payment} starts={intervals} ledger-bytes={len(original)} unchanged-sha256={hashlib.sha256(original).hexdigest()}")
    print(replay)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura22-stop-") as folder:
        run(args.exe.resolve(strict=True), Path(folder))
