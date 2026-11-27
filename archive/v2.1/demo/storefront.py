"""Local HTTP storefront for a running AURA shop. Run shop.py DIR serve separately."""
import argparse
import html
import json
import re
import secrets
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from shop import APP, BIN, SUFFIX


MAX_BODY = 4096
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,64}")


class Rejection(Exception):
    def __init__(self, code, message):
        self.code = code
        self.message = message


def pairs(items):
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("duplicate field")
    return fields


class Storefront:
    def __init__(self, directory):
        self.project = directory / "project"
        self.admission = threading.Lock()
        self.form_token = secrets.token_hex(24)

    def native(self, *args):
        try:
            result = subprocess.run([BIN / ("aura" + SUFFIX), self.project, *args],
                                    capture_output=True, encoding="utf-8", timeout=12, check=True)
        except (OSError, subprocess.SubprocessError):
            raise Rejection(503, "AURA unavailable; retry with the same order ID")
        return json.loads(result.stdout)

    def status(self):
        return self.native("s-status", APP)

    def order(self, identity, snapshot):
        state = snapshot["state"]
        entry = state["orders"].get(identity)
        if entry is not None:
            return {"id": identity, **entry, "notification": state["notices"].get(identity)}
        # The service has already persisted accepted inputs before they reach application state.
        offset = 0
        while True:
            page = self.native("s-tasks", APP, str(offset), "32")
            for task in page:
                if task["parent"] or task["route"] != "order" or task["input"]["id"] != identity:
                    continue
                outcome = task.get("outcome", {}).get("status")
                status = outcome if outcome in ("cancelled", "error", "revoked") else "pending"
                if task["phase"] == "published" and status == "pending":
                    # A published root may have been explicitly archived or its delivery failed.
                    latest = self.status()["state"]
                    entry = latest["orders"].get(identity)
                    if entry is not None:
                        return {"id": identity, **entry, "notification": latest["notices"].get(identity)}
                    status = "closed"
                return {**task["input"], "status": status, "notification": None}
            if len(page) < 32:
                return None
            offset += len(page)

    def submit(self, value):
        # The component sequence belongs to this gateway. Rebuild identity from the
        # durable core so a lost HTTP reply or gateway restart is safe to retry.
        with self.admission:
            snapshot = self.status()
            old = self.order(value["id"], snapshot)
            if old is not None:
                if (old["sku"], old["qty"]) != (value["sku"], value["qty"]):
                    raise Rejection(409, "order ID already belongs to different parameters")
                return 200, {"id": value["id"], "status": "duplicate"}
            if value["sku"] not in snapshot["state"]["prices"]:
                raise Rejection(422, "unknown item")
            with tempfile.TemporaryDirectory(prefix="aura-http-order-") as scratch:
                payload = Path(scratch) / "order.json"
                payload.write_text(json.dumps(value), encoding="utf-8")
                sequence = snapshot["watermarks"]["component"] + 1
                receipt = self.native("s-submit", APP, "component", str(sequence), "order", payload)
            status = receipt["status"]
            if status not in ("accepted", "duplicate"):
                raise Rejection(429 if status == "queue-full" else 503, status)
            return (202 if status == "accepted" else 200), {
                "id": value["id"], "status": status, "root": receipt["root"]}


STYLES = """
:root {color-scheme:light; font:100%/1.5 Inter,system-ui,sans-serif; color:#182820; background:#f4f3ec}
* {box-sizing:border-box}
body {margin:0}
main {max-width:48rem; margin:3rem auto; padding:0 clamp(1rem,4vw,3rem) 3rem}
h1,h2 {font-family:"Source Sans 3",system-ui,sans-serif; line-height:1.15}
h1 {font-size:clamp(2rem,6vw,3.25rem); margin:0 0 2rem; letter-spacing:-.03em}
h2 {font-size:1.2rem; margin:2rem 0 .75rem}
table {width:100%; border-collapse:collapse; font-variant-numeric:tabular-nums}
th,td {text-align:left; border-bottom:1px solid #c2c9bd; padding:.65rem .4rem}
th {font-size:.9rem; color:#415446}
form {display:grid; grid-template-columns:2fr 1.2fr 1fr; gap:.9rem; align-items:end}
label {display:grid; gap:.3rem}
input,select,button {font:inherit; min-width:0; padding:.5rem; border-radius:.25rem; border:1px solid #707d72}
button {justify-self:start; padding:.55rem 1.2rem; color:#fff; background:#214e39; cursor:pointer}
a {color:#24523e}
dl {display:grid; grid-template-columns:auto 1fr; gap:.5rem 1.25rem}
dd {margin:0; overflow-wrap:anywhere}
@media(max-width:36rem) {main {margin:1.5rem auto} form {grid-template-columns:1fr}}
"""


def page(title, body):
    return (f'<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width, initial-scale=1"><title>{title}</title><link rel="stylesheet" href="/shop.css">'
            f'<main><h1>{title}</h1>{body}</main></html>')


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, code, value, *, location=None, media=None):
        is_html = isinstance(value, str)
        body = (value if is_html else json.dumps(value, ensure_ascii=False)).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", (media or ("text/html" if is_html else "application/json")) + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("Cache-Control", "no-store")
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def host(self):
        host = self.headers.get("Host")
        port = self.server.server_port
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if port == 80:
            allowed.update(("127.0.0.1", "localhost"))
        if host not in allowed:
            raise Rejection(403, "local host required")
        return host

    def listing(self):
        state = self.server.shop.status()["state"]
        rows = []
        options = []
        for sku, price in sorted(state["prices"].items()):
            name = html.escape(sku)
            rows.append(f"<tr><td>{name}</td><td>{price}</td><td>{state['stock'].get(sku, 0)}</td></tr>")
            options.append(f'<option value="{name}">{name}</option>')
        token = self.server.shop.form_token
        return page("Магазин AURA",
                    "<h2>Каталог</h2><table><thead><tr><th>Товар</th><th>Цена за штуку</th>"
                    "<th>Остаток</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
                    '<h2>Оформить заказ</h2><form method="post" action="/orders">'
                    f'<input name="token" type="hidden" value="{token}">'
                    '<label>Номер заказа <input name="id" required maxlength="64" pattern="[A-Za-z0-9_\\-]+"></label> '
                    '<label>Товар <select name="sku">' + "".join(options) + "</select></label> "
                    '<label>Количество <input type="number" name="qty" min="1" max="1000000" value="1" required></label> '
                    '<button type="submit">Заказать</button></form>'
                    "<p>Для повтора запроса используйте тот же номер заказа, товар и количество.</p>")

    def do_GET(self):
        try:
            self.host()
            path = urlsplit(self.path).path
            if path == "/":
                return self.reply(200, self.listing())
            if path == "/shop.css":
                return self.reply(200, STYLES, media="text/css")
            prefix = "/orders/"
            if not path.startswith(prefix) or not IDENTIFIER.fullmatch(path[len(prefix):]):
                raise Rejection(404, "not found")
            identity = path[len(prefix):]
            shop = self.server.shop
            order = shop.order(identity, shop.status())
            if order is None:
                raise Rejection(404, "order not found")
            if "text/html" in self.headers.get("Accept", ""):
                labels = {"id": "Номер заказа", "sku": "Товар", "qty": "Количество", "total": "Сумма",
                          "status": "Статус", "notification": "Уведомление"}
                details = "".join(f"<dt>{labels[k]}</dt><dd>{html.escape(str(v))}</dd>"
                                  for k, v in order.items() if k in labels and v is not None)
                return self.reply(200, page("Заказ " + html.escape(identity), f'<dl>{details}</dl>'
                                            '<p><a href="">Обновить статус</a> · <a href="/">Каталог</a></p>'))
            self.reply(200, order)
        except Rejection as exc:
            self.reply(exc.code, {"error": exc.message})

    def do_POST(self):
        try:
            host = self.host()
            if self.path != "/orders":
                raise Rejection(404, "not found")
            origin = self.headers.get("Origin")
            if (origin is not None and origin != "http://" + host) or self.headers.get("Sec-Fetch-Site") == "cross-site":
                raise Rejection(403, "cross-origin submission refused")
            lengths = self.headers.get_all("Content-Length", [])
            if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                raise Rejection(400, "one content length required")
            count = int(lengths[0])
            if not 0 < count <= MAX_BODY:
                raise Rejection(413, "body must be 1 to 4096 bytes")
            raw = self.rfile.read(count)
            if len(raw) != count:
                raise Rejection(400, "incomplete request")
            content = raw.decode("utf-8")
            media = self.headers.get_content_type()
            form = media == "application/x-www-form-urlencoded"
            if form:
                value = pairs(parse_qsl(content, keep_blank_values=True, strict_parsing=True,
                                        errors="strict", max_num_fields=4))
                if value.pop("token", None) != self.server.shop.form_token:
                    raise Rejection(403, "refresh the order form")
                if not re.fullmatch(r"[0-9]{1,7}", value.get("qty", "")):
                    raise ValueError()
                value["qty"] = int(value["qty"])
            elif media == "application/json":
                value = json.loads(content, object_pairs_hook=pairs)
            else:
                raise Rejection(415, "use application/json or a shop order form")
            if (not isinstance(value, dict) or set(value) != {"id", "sku", "qty"}
                    or any(type(value[k]) is not str or not IDENTIFIER.fullmatch(value[k]) for k in ("id", "sku"))
                    or type(value["qty"]) is not int or not 1 <= value["qty"] <= 1000000):
                raise ValueError()
            code, receipt = self.server.shop.submit(value)
            location = "/orders/" + value["id"]
            self.reply(303 if form else code, receipt, location=location)
        except (ValueError, RecursionError):
            self.reply(400, {"error": "invalid order; expected id, sku and a positive integer qty"})
        except Rejection as exc:
            self.reply(exc.code, {"error": exc.message})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port outside 0..65535")
    shop = Storefront(args.directory.resolve())
    try:
        shop.status()
    except Rejection as exc:
        parser.exit(1, exc.message + "\n")
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        server.shop = shop
        print(f"http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
