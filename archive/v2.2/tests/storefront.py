"""Exercise the public storefront, an independent shop daemon and the payment adapter."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def require(condition, details):
    if not condition:
        raise AssertionError(details)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    opts = parser.parse_args()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    records = []

    def record(check, **fields):
        row = json.dumps({"check": check, **fields}, sort_keys=True)
        records.append(row)
        print(row, flush=True)

    with tempfile.TemporaryDirectory(prefix="aura22-http-shop-") as tmp:
        shopdir = Path(tmp) / "shop"
        owner = [sys.executable, str(ROOT / "demo/shop.py"), str(shopdir)]

        def shop(*words):
            return subprocess.run([*owner, *words], env=env, capture_output=True, text=True,
                                  timeout=30, check=True).stdout.strip()

        @contextmanager
        def gateway():
            proc = subprocess.Popen([sys.executable, str(ROOT / "demo/storefront.py"), str(shopdir),
                                     "--port", "0"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True)
            try:
                line = proc.stdout.readline().strip()
                address = urlsplit(line)
                require(address.hostname == "127.0.0.1" and address.port, line)
                yield address.port
            finally:
                proc.terminate()
                proc.communicate(timeout=8)

        def request(port, method, path, body=None, headers=None):
            conn = HTTPConnection("127.0.0.1", port, timeout=15)
            try:
                conn.request(method, path, body, headers or {})
                response = conn.getresponse()
                data = response.read().decode("utf-8")
                if response.getheader("Content-Type").startswith("application/json"):
                    data = json.loads(data)
                return response.status, dict(response.getheaders()), data
            finally:
                conn.close()

        def post(port, order, **headers):
            return request(port, "POST", "/orders", json.dumps(order),
                           {"Content-Type": "application/json", **headers})

        def wait_orders(port, expected):
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                observed = {k: request(port, "GET", "/orders/" + k)[2] for k in expected}
                if all(value.get("notification") for value in observed.values()):
                    return observed
                time.sleep(.025)
            raise AssertionError(observed)

        shop("init")
        daemon = subprocess.Popen([*owner, "serve"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True)
        try:
            with gateway() as port:
                status, headers, catalog = request(port, "GET", "/")
                require(status == 200 and all(tag in catalog for tag in ("<table>", "<form", "Каталог", "Оформить заказ", "tea")), catalog)
                css_status, css_headers, css = request(port, "GET", "/shop.css")
                require(css_status == 200 and css_headers["Content-Type"].startswith("text/css") and
                        "@media" in css and "style-src 'self'" in headers["Content-Security-Policy"], "stylesheet")
                token = re.search(r'name="token" type="hidden" value="([a-f0-9]+)"', catalog).group(1)
                require(request(port, "GET", "/orders/absent")[0] == 404, "unknown order")
                require(request(port, "GET", "/", headers={"Host": "untrusted.invalid"})[0] == 403, "foreign host")
                record("loopback-catalog", host=platform.system(), machine=platform.machine(),
                       utc=datetime.now(timezone.utc).isoformat(), catalog=200, unknown_order=404)
                inputs = [{"id": item, "sku": "tea", "qty": 1} for item in ("A", "B")]
                gate = threading.Barrier(2)

                def simultaneous(order):
                    gate.wait(timeout=5)
                    return post(port, order)

                with ThreadPoolExecutor(max_workers=2) as pool:
                    receipts = list(pool.map(simultaneous, inputs))
                require(all(code == 202 and body["status"] == "accepted" for code, _, body in receipts),
                        receipts)
                require({body["root"] for _, _, body in receipts} == {1, 2}, receipts)
                live = wait_orders(port, ("A", "B"))
                require(sorted(v["status"] for v in live.values()) == ["paid", "sold-out"], live)
                require(all(v["notification"] == v["status"] for v in live.values()), live)
                record("concurrent-last-unit", admissions=[r[2] for r in receipts],
                       orders={k: v["status"] for k, v in live.items()},
                       notices={k: v["notification"] for k, v in live.items()})
                unknown = {"id": "bad", "sku": "unknown", "qty": 2}
                require(post(port, unknown)[0] == 422, "unknown SKU consumed")
                require(post(port, inputs[0], Origin="https://untrusted.invalid")[0] == 403, "foreign origin")
                require(post(port, {**inputs[0], "qty": True})[0] == 400, "boolean quantity")
                require(request(port, "POST", "/orders", "x"*4097)[0] == 413, "payload too large")
                form = {"id": "C", "sku": "cup", "qty": "1"}
                form_headers = {"Content-Type": "application/x-www-form-urlencoded"}
                require(request(port, "POST", "/orders", urlencode(form), form_headers)[0] == 403, "unverified form")
                code, headers, _ = request(port, "POST", "/orders", urlencode({**form, "token": token}), form_headers)
                require(code == 303 and headers["Location"] == "/orders/C", headers)
                c = wait_orders(port, ("C",))["C"]
                html_result = request(port, "GET", "/orders/C", headers={"Accept": "text/html"})
                require(c["status"] == "paid" and html_result[0] == 200 and "paid" in html_result[2], c)
                record("browser-form", redirect=code, location=headers["Location"], status=c["status"])
            with gateway() as port:
                require(post(port, inputs[0])[0] == 200, "lost HTTP receipt created another order")
                require(post(port, {**inputs[0], "qty": 2})[0] == 409, "changed retry accepted")
                state = json.loads(shop("status"))
                require(state["through"] == 3 and state["watermarks"]["component"] == 3
                        and state["watermarks"]["user"] == 0 and state["state"]["stock"]["tea"] == 0, state)
                record("gateway-restart", retry=200, conflicting_retry=409, watermarks=state["watermarks"],
                       accepted_roots=state["through"], remaining_tea=state["state"]["stock"]["tea"])
                # Open the restored service with an idle queue and delay starting its worker
                # so the HTTP observation of an accepted yet unpublished order is deterministic.
                shop("stop")
                out, err = daemon.communicate(timeout=12)
                require(daemon.returncode == 0, (out, err))
                shop("resume")
                pending_order = {"id": "P", "sku": "cup", "qty": 1}
                require(post(port, pending_order)[0] == 202, "pending admission")
                queued = request(port, "GET", "/orders/P")[2]
                require(queued["status"] == "pending" and queued["notification"] is None, queued)
                require(post(port, pending_order)[0] == 200, "pending duplicate")
                daemon = subprocess.Popen([*owner, "serve"], env=env, stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True)
                completed = wait_orders(port, ("P",))["P"]
                require(completed["status"] == "paid" and json.loads(shop("status"))["through"] == 4, completed)
                record("unpublished-order", first_status=queued["status"], duplicate=200,
                       final_status=completed["status"], notification=completed["notification"])
                refused = {"id": "D", "sku": "kit", "qty": 1}
                require(post(port, refused)[0] == 202, "declinable order missing")
                result = wait_orders(port, ("D",))["D"]
                require(result["status"] == "declined" and result["notification"] == "declined", result)
                require(post(port, refused)[0] == 200, "duplicate HTTP release")
                record("declined-payment", order="D", notice=result["notification"], duplicate=200)
            audit = json.loads(shop("audit"))
            require(audit["status"] == "consistent" and audit["operations"] == 4 and audit["paid"] == 3
                    and audit["compensated"] == 1 and audit["pending"] == audit["review"] == audit["ownerRequired"] == 0
                    and audit["stock"] == {"cup": 2, "kit": 2, "tea": 0}, audit)
            record("business-audit", **audit)
            replay = shop("replay")
            require(replay.startswith("match app=shop "), replay)
            record("core-replay", result=replay)
        finally:
            if daemon.poll() is None:
                shop("stop")
            out, err = daemon.communicate(timeout=12)
            require(daemon.returncode == 0, (out, err))
    if opts.evidence is not None:
        opts.evidence.write_bytes(("\n".join(records) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()
