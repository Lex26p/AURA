"""AURA's loopback-only demonstration provider. All money and receipts are fictitious."""
import argparse
import contextlib
import hashlib
import hmac
import os
import secrets
import json
import re
import socketserver
import sqlite3
import struct
import sys
import time
import uuid
from pathlib import Path

PROTOCOL = "AURA-pay/2"
HELLO = {"protocol", "service", "policy", "verb", "nonce"}
ACTION = HELLO | {"operation", "charge", "challenge", "mac"}
FAULTS = ("ok", "refuse", "drop-before", "drop-after", "pause-after")


def connect(path, create=False):
    if create:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        db = sqlite3.connect(path, timeout=5)
    else:
        db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA synchronous=FULL")
    return db


@contextlib.contextmanager
def transaction(path, *, create=False, writing=True):
    with contextlib.closing(connect(path, create)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE" if writing else "BEGIN")
            yield db


def initialize(path, alias, policy):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", alias):
        raise ValueError("service alias must use 1..80 ASCII letters, digits, '.', '_' or '-'")
    with transaction(path, create=True) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS provider
            (id INTEGER PRIMARY KEY CHECK (id=1), alias TEXT NOT NULL, identity TEXT NOT NULL,
            policy TEXT NOT NULL, secret TEXT NOT NULL, fault TEXT NOT NULL DEFAULT 'ok', charges INTEGER NOT NULL DEFAULT 0,
            queries INTEGER NOT NULL DEFAULT 0, held INTEGER NOT NULL DEFAULT 0,
            release_epoch INTEGER NOT NULL DEFAULT 0)""")
        db.execute("""CREATE TABLE IF NOT EXISTS receipts
            (operation TEXT NOT NULL, number INTEGER NOT NULL, order_id TEXT NOT NULL,
            amount INTEGER NOT NULL, outcome TEXT NOT NULL, receipt TEXT NOT NULL,
            PRIMARY KEY (operation,number))""")
        provider = db.execute("SELECT * FROM provider WHERE id=1").fetchone()
        if provider is None:
            identity = "svc-" + uuid.uuid4().hex
            db.execute("INSERT INTO provider(id,alias,identity,policy,secret) VALUES(1,?,?,?,?)",
                       (alias, identity, policy, secrets.token_hex(32)))
            return identity
        if (provider["alias"], provider["policy"]) != (alias, policy):
            raise ValueError("ledger already belongs to a different service alias or policy")
        return provider["identity"]


def stats(path):
    with transaction(path, writing=False) as db:
        meta = db.execute("SELECT identity,policy,fault,charges,queries,held FROM provider").fetchone()
        counts = db.execute("""SELECT count(*) AS receipts,
            count(CASE WHEN outcome='success' THEN 1 END) AS debits FROM receipts""").fetchone()
        return {**dict(meta), **dict(counts)}


def owner_control(path, fault):
    with transaction(path) as db:
        if fault is None:
            db.execute("UPDATE provider SET held=0,release_epoch=release_epoch+1 WHERE id=1")
        else:
            db.execute("UPDATE provider SET fault=? WHERE id=1", (fault,))


def charge_or_query(path, req, authenticated_key):
    """Returns (status, receipt, release epoch to await). A None status drops the reply."""
    op, charge = req["operation"], req["charge"]
    with transaction(path) as db:
        meta = db.execute("SELECT * FROM provider WHERE id=1").fetchone()
        if (meta["identity"] != req["service"] or meta["policy"] != req["policy"]
                or not hmac.compare_digest(meta["secret"], authenticated_key)):
            return None, "", None
        row = db.execute("SELECT * FROM receipts WHERE operation=? ORDER BY number DESC LIMIT 1",
                         (op,)).fetchone()
        query = req["verb"] == "query"
        if query:
            db.execute("UPDATE provider SET queries=queries+1 WHERE id=1")
        else:
            db.execute("UPDATE provider SET charges=charges+1 WHERE id=1")
        if row and (row["order_id"], row["amount"]) != (charge["order"], charge["amount"]):
            return "conflict", "", None
        if query or (row and meta["policy"] == "idempotent"):
            if row is None:
                return "absent", "", None
            if row["number"] != 1:
                return "unknown", "", None
            return row["outcome"], row["receipt"], None

        fault = meta["fault"]
        db.execute("UPDATE provider SET fault='ok' WHERE id=1")
        if fault == "drop-before":
            return None, "", None
        number = row["number"] + 1 if row else 1
        outcome = "refused" if fault == "refuse" else "success"
        receipt = f"{outcome}-{op}-{number}"
        db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",
                   (op, number, charge["order"], charge["amount"], outcome, receipt))
        if fault == "pause-after":
            db.execute("UPDATE provider SET held=held+1 WHERE id=1")
            return outcome, receipt, meta["release_epoch"]
        if fault == "drop-after":
            return None, "", None
        return outcome, receipt, None


def read_exact(stream, size):
    data = stream.read(size)
    if len(data) != size:
        raise EOFError
    return data


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def read_frame(stream):
    size, = struct.unpack("!I", read_exact(stream, 4))
    if not 1 <= size <= 1024 * 1024:
        raise ValueError("invalid frame size")
    return json.loads(read_exact(stream, size).decode("utf-8"), object_pairs_hook=unique_fields)


def send_frame(stream, obj):
    data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stream.write(struct.pack("!I", len(data)) + data)
    stream.flush()


def proof(secret, *fields):
    message = bytearray()
    for value in fields:
        raw = str(value).encode("utf-8", "strict")
        message.extend(str(len(raw)).encode("ascii") + b":" + raw)
    return hmac.new(secret.encode("ascii"), message, hashlib.sha256).hexdigest()


def action_fields(req):
    return [req["protocol"], req["service"], req["policy"], req["nonce"], req["challenge"],
            req["verb"], req["operation"], req["charge"]["order"], req["charge"]["amount"]]


def valid_action(req, hello, challenge):
    if not isinstance(req, dict) or req.keys() != ACTION:
        return False
    if any(req[k] != hello[k] for k in ("protocol", "policy", "service", "nonce")):
        return False
    if req["challenge"] != challenge or not isinstance(req["mac"], str) or not re.fullmatch("[0-9a-f]{64}", req["mac"]):
        return False
    if req["verb"] not in ("charge", "query"):
        return False
    if not isinstance(req["operation"], str) or not re.fullmatch("[a-f0-9]{64}", req["operation"]):
        return False
    charge = req["charge"]
    if not isinstance(charge, dict) or charge.keys() != {"order", "amount"}:
        return False
    if not isinstance(charge["order"], str) or not charge["order"]:
        return False
    charge["order"].encode("utf-8", "strict")
    return type(charge["amount"]) is int and 0 < charge["amount"] <= 2**63 - 1


class Handler(socketserver.StreamRequestHandler):
    timeout = 15

    def handle(self):
        server = self.server
        try:
            hello = read_frame(self.rfile)
            if not isinstance(hello, dict) or set(hello) != HELLO:
                return
            nonce = hello["nonce"]
            if not isinstance(nonce, str) or not re.fullmatch("[0-9a-f]{64}", nonce):
                return
            expected = {"protocol": PROTOCOL, "service": server.identity,
                        "policy": server.policy, "verb": "hello", "nonce": nonce}
            if hello != expected:
                return
            challenge = secrets.token_hex(32)
            with transaction(server.path, writing=False) as db:
                identity, policy, secret = db.execute("SELECT identity,policy,secret FROM provider").fetchone()
            if identity != server.identity or policy != server.policy:
                return
            signature = proof(secret, "ready", PROTOCOL, identity, policy, nonce, challenge)
            send_frame(self.wfile, {**hello, "verb": "ready", "challenge": challenge, "mac": signature})
            req = read_frame(self.rfile)
            if not valid_action(req, hello, challenge):
                return
            fields = action_fields(req)
            if not hmac.compare_digest(req["mac"], proof(secret, "request", *fields)):
                return
            status, receipt, held_epoch = charge_or_query(server.path, req, secret)
            if status is None:
                return
            if held_epoch is not None:
                # Poll outside the transaction. Reconciliation and owner observation remain possible.
                end = time.monotonic() + 30
                while time.monotonic() < end:
                    with transaction(server.path, writing=False) as db:
                        epoch, = db.execute("SELECT release_epoch FROM provider").fetchone()
                    if epoch != held_epoch:
                        break
                    time.sleep(0.025)
                else:
                    with transaction(server.path) as db:
                        db.execute("""UPDATE provider SET held=held-1
                                   WHERE release_epoch=? AND held>0""", (held_epoch,))
                    return
            send_frame(self.wfile, {**req, "status": status, "receipt": receipt,
                                    "proof": proof(secret, "reply", *fields, status, receipt)})
        except (ValueError, EOFError, OSError, sqlite3.Error, RecursionError):
            # Transport errors cannot undo an already committed receipt.
            return


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def write_grant(db_path, port, max_amount, output):
    if not 1 <= port <= 65535 or not 1 <= max_amount <= 2**63-1:
        raise ValueError("invalid port or amount limit")
    with transaction(db_path, writing=False) as db:
        identity, policy, secret = db.execute("SELECT identity,policy,secret FROM provider").fetchone()
    path = Path(output).absolute()
    keyfile = path.with_name(path.name + ".key")
    config = {"port": port, "maxAmount": max_amount, "service": identity,
              "policy": policy, "keyFile": str(keyfile)}
    # Both files inherit the trusted owner directory ACL on Windows. Unix mode is owner-only.
    def exclusive(target):
        return os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                         "w", encoding="utf-8", newline="\n")
    # Once the config becomes visible its credential is already complete. Concurrent writers
    # cannot replace either file. Remove only files exclusively created by this invocation.
    with exclusive(keyfile) as key:
        try:
            key.write(secret + "\n")
            key.flush()
        except OSError:
            key.close()
            keyfile.unlink()
            raise
    try:
        with exclusive(path) as cfg:
            try:
                json.dump(config, cfg, sort_keys=True)
                cfg.flush()
            except OSError:
                cfg.close()
                path.unlink()
                raise
    except OSError:
        keyfile.unlink()
        raise
    print("created owner grant configuration")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="cmd", required=True)
    for cmd in ("init", "serve", "stats", "fault", "release", "grant-config"):
        p = sub.add_parser(cmd)
        p.add_argument("db")
        if cmd in ("init", "serve"):
            p.add_argument("--service", required=True)
            p.add_argument("--policy", choices=("idempotent", "manual"), required=True)
        if cmd == "serve":
            p.add_argument("--port", type=int, default=0)
        if cmd == "grant-config":
            p.add_argument("--port", type=int, required=True)
            p.add_argument("--max-amount", type=int, required=True)
            p.add_argument("--output", required=True)
        if cmd == "fault":
            p.add_argument("action", choices=FAULTS)
    args = cli.parse_args()
    if args.cmd == "grant-config":
        write_grant(args.db, args.port, args.max_amount, args.output)
    elif args.cmd == "stats":
        print(json.dumps(stats(args.db), sort_keys=True))
    elif args.cmd in ("fault", "release"):
        owner_control(args.db, args.action if args.cmd == "fault" else None)
        print("OK")
    else:
        identity = initialize(args.db, args.service, args.policy)
        if args.cmd == "init":
            print(f"service={identity}", flush=True)
            return
        if not 0 <= args.port <= 65535:
            raise ValueError("port outside 0..65535")
        with Server(("127.0.0.1", args.port), Handler) as server:
            server.identity, server.policy, server.path = identity, args.policy, args.db
            print(f"port={server.server_address[1]}", flush=True)
            print(f"service={identity}", flush=True)
            server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
