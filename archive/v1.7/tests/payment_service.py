"""Independent wire-level provider tests and native adapter tests on loopback."""
import concurrent.futures
import contextlib
import hashlib
import json
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

SERVICE = Path(__file__).resolve().parents[1] / "demo" / "payment_service.py"
PROBE = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 else None
CHARGE = {"order": "Заказ/α\0", "amount": 9223372036854775807}


def owner(*args, good=True):
    proc = subprocess.run([sys.executable, str(SERVICE), *map(str, args)], capture_output=True,
                          text=True, timeout=15)
    if (proc.returncode == 0) != good:
        raise AssertionError((proc.returncode, proc.stderr))
    return proc.stdout.strip()


@contextlib.contextmanager
def provider(path, policy="idempotent"):
    p = subprocess.Popen([sys.executable, str(SERVICE), "serve", str(path), "--service", "demo",
                          "--policy", policy], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True)
    try:
        port_line = p.stdout.readline().strip()
        identity_line = p.stdout.readline().strip()
        if not port_line.startswith("port=") or not identity_line.startswith("service="):
            raise RuntimeError(f"service startup failed: {port_line!r} {identity_line!r}")
        yield int(port_line[5:]), identity_line[8:], policy
    finally:
        p.terminate()
        p.communicate(timeout=10)


def frame(obj):
    data = json.dumps(obj, separators=(",", ":")).encode()
    return struct.pack("!I", len(data)) + data


def take(sock, count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count-len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return data


def receive(sock):
    size, = struct.unpack("!I", take(sock, 4))
    if not 0 < size <= 2**21:
        raise AssertionError(size)
    return json.loads(take(sock, size))


def operation(label):
    return hashlib.sha256(label.encode()).hexdigest()


def exchange(binding, label, verb="charge", charge=CHARGE):
    port, identity, policy = binding
    hello = dict(protocol="AURA-pay/1", verb="hello", service=identity, policy=policy)
    request = {**hello, "verb": verb, "charge": charge, "operation": operation(label)}
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(frame(hello))
        ready = receive(sock)
        if ready != {**hello, "verb": "ready"}:
            raise AssertionError(ready)
        sock.sendall(frame(request))
        response = receive(sock)
        for key, value in request.items():
            if response[key] != value:
                raise AssertionError((key, response[key], value))
        return response["status"], response["receipt"]


def probe(binding, verb):
    result = subprocess.run([str(PROBE), *map(str, binding), verb], check=True,
                            capture_output=True, text=True, timeout=18)
    return json.loads(result.stdout)


class ServiceTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "ledger.db"
        self.extra = Path(temp.name) / "second.db"

    def stats(self):
        return json.loads(owner("stats", self.db))

    def test_idempotent_parallel_and_parameter_conflict(self):
        with provider(self.db) as b:
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                answers = list(pool.map(lambda _: exchange(b, "concurrent"), range(10)))
            self.assertEqual(set(answers), {answers[0]})
            self.assertEqual(answers[0][0], "success")
            self.assertTrue(answers[0][1])
            self.assertEqual(exchange(b, "concurrent", charge={**CHARGE, "amount": 77}),
                             ("conflict", ""))
            self.assertEqual(exchange(b, "concurrent", "query", {**CHARGE, "order": "changed"}),
                             ("conflict", ""))
            self.assertEqual(exchange(b, "concurrent", "query"), answers[0])
            m = self.stats()
            self.assertEqual((m["debits"], m["receipts"], m["charges"], m["queries"]),
                             (1, 1, 11, 2))

    def test_loss_before_and_after_and_durable_refusal(self):
        with provider(self.db) as b:
            owner("fault", self.db, "drop-before")
            with self.assertRaises(EOFError):
                exchange(b, "before")
            self.assertEqual(exchange(b, "before", "query"), ("absent", ""))
            owner("fault", self.db, "drop-after")
            with self.assertRaises(EOFError):
                exchange(b, "after")
            self.assertEqual(self.stats()["debits"], 1)
            owner("fault", self.db, "refuse")
            refusal = exchange(b, "refused")
            self.assertEqual(refusal[0], "refused")
        with provider(self.db) as restarted:
            self.assertEqual(restarted[1], b[1])
            self.assertEqual(exchange(restarted, "refused"), refusal)
            self.assertEqual(exchange(restarted, "refused", "query"), refusal)
            recovery = exchange(restarted, "after", "query")
            self.assertEqual(recovery[0], "success")
            self.assertEqual(exchange(restarted, "after"), recovery)
            self.assertEqual((self.stats()["debits"], self.stats()["receipts"]), (1, 2))

    def test_ledger_and_policy_pinned_before_charge(self):
        identity = owner("init", self.extra, "--service", "demo", "--policy", "idempotent")[8:]
        with provider(self.db) as b:
            self.assertNotEqual(b[1], identity)
            for wrong in [(b[0], identity, b[2]), (b[0], b[1], "manual")]:
                with self.assertRaises(EOFError):
                    exchange(wrong, "wrong")
            owner("init", self.db, "--service", "demo", "--policy", "manual", good=False)
            self.assertEqual(self.stats()["charges"], 0)

    def test_manual_provider_demonstrates_unsafe_raw_retry(self):
        with provider(self.db, "manual") as b:
            first = exchange(b, "not-idempotent")
            self.assertEqual(first, exchange(b, "not-idempotent", "query"))
            duplicate = exchange(b, "not-idempotent")
            self.assertNotEqual(first[1], duplicate[1])
            self.assertEqual(exchange(b, "not-idempotent", "query"), ("unknown", ""))
            self.assertEqual(self.stats()["debits"], 2)

    def test_committed_effect_is_visible_while_response_held(self):
        with provider(self.db) as b:
            owner("fault", self.db, "pause-after")
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                waiting = pool.submit(exchange, b, "held")
                try:
                    end = time.monotonic() + 5
                    while not self.stats()["held"] and time.monotonic() < end:
                        time.sleep(0.02)
                    self.assertEqual(self.stats()["held"], 1)
                    self.assertFalse(waiting.done())
                    fact = exchange(b, "held", "query")
                    self.assertEqual(fact[0], "success")
                    self.assertEqual(self.stats()["debits"], 1)
                finally:
                    owner("release", self.db)
                self.assertEqual(waiting.result(timeout=4), fact)
            self.assertEqual(self.stats()["held"], 0)

    @unittest.skipUnless(PROBE, "native adapter probe not supplied")
    def test_native_exchange(self):
        with provider(self.db) as b:
            self.assertEqual(probe(b, "query"), {"status":"absent", "receipt":""})
            self.assertEqual(probe((b[0], b[1], "manual"), "charge"), {"status":"unknown", "receipt":""})
            self.assertEqual(self.stats()["charges"], 0)
            owner("fault", self.db, "drop-after")
            self.assertEqual(probe(b, "charge"), {"status":"unknown", "receipt":""})
            paid = probe(b, "query")
            self.assertEqual(paid["status"], "success")
            self.assertTrue(paid["receipt"])
            self.assertEqual(paid, probe(b, "charge"))
            self.assertEqual(self.stats()["debits"], 1)
        with provider(self.extra) as b:
            owner("fault", self.extra, "refuse")
            denied = probe(b, "charge")
            self.assertEqual(denied["status"], "refused")
            self.assertEqual(denied, probe(b, "query"))

    @unittest.skipUnless(PROBE, "native adapter probe not supplied")
    def test_native_rejects_malformed_replies(self):
        for mutation in ("wrong_hello", "receipt", "operation", "charge", "absent", "extra", "oversize"):
            with self.subTest(mutation=mutation), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(5)
                def fake_peer():
                    with listener.accept()[0] as client:
                        client.settimeout(4)
                        hello = receive(client)
                        if mutation == "wrong_hello":
                            client.sendall(frame({**hello, "verb":"ready", "policy":"manual"}))
                            self.assertEqual(client.recv(1), b"")
                            return
                        client.sendall(frame({**hello, "verb":"ready"}))
                        req = receive(client)
                        if mutation == "oversize":
                            client.sendall(struct.pack("!I", 2**21+1))
                            return
                        reply = {**req, "status":"success", "receipt":"example"}
                        edits = {"receipt":{"receipt":""}, "operation":{"operation":"0"*64},
                                 "charge":{"charge":{"order":"other","amount":37}},
                                 "absent":{"status":"absent","receipt":""}, "extra":{"other":True}}
                        client.sendall(frame({**reply, **edits[mutation]}))
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    job = pool.submit(fake_peer)
                    reply = probe((listener.getsockname()[1], "svc-"+"1"*32, "idempotent"), "charge")
                    job.result(timeout=5)
                self.assertEqual(reply, {"status":"unknown", "receipt":""})


if __name__ == "__main__":
    unittest.main(verbosity=2)
