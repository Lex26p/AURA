"""Exercise durable physical outcomes, correlation and replay on generated local fixtures."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import threading
import zlib

sys.dont_write_bytecode = True
from capabilities import model, OLD, INPUT, CALLBACK
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "demo"))
from payment_service import Server, Handler, initialize, stats


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def wire(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def with_field(image, selected, transform):
    """Change one field in a private test image; preserve the container integrity check."""
    check(image[:8] == b"AURAIMG\x11", "unexpected fixture version")
    payload = memoryview(image)[16:]
    size, = struct.unpack_from(">I", payload)
    start = 4
    out = bytearray(payload[:4])
    found = False
    for _ in range(size):
        n, = struct.unpack_from(">I", payload, start)
        key = bytes(payload[start + 4:start + 4 + n])
        out.extend(payload[start:start + 4 + n])
        start += n + 4
        n, = struct.unpack_from(">I", payload, start)
        value = bytes(payload[start + 4:start + 4 + n])
        if key.decode() == selected:
            replacement = transform(value.decode()).encode()
            check(replacement != value, "test fixture field unchanged")
            value = replacement
            found = True
        out.extend(struct.pack(">I", len(value)) + value)
        start += n + 4
    check(found and start == len(payload), "test fixture field not found")
    return image[:8] + struct.pack(">II", len(out), zlib.crc32(out)) + out


def exercise(exe, work, server):
    project = work / "live"
    env = {k: v for k, v in os.environ.items() if k not in ("AURA_CRASH", "AURA_EFFECT_CRASH")}

    def run(*args, code=0, location=project, crash=None):
        proc = subprocess.run([exe, location, *map(str, args)], capture_output=True,
                              encoding="utf-8", timeout=20,
                              env={**env, "AURA_EFFECT_CRASH": crash} if crash else env)
        check(proc.returncode == code, f"{args}: expected {code}\n{proc.stdout}{proc.stderr}")
        return (proc.stdout + proc.stderr).strip()

    def file(name, obj):
        path = work / (name + ".json")
        path.write_text(wire(obj), encoding="utf-8")
        return path

    m = model()
    allow = ["not", ["eq", ["get", INPUT, "order"], ["lit", "Text", "local-reject"]]]
    m["events"]["receive"]["next"] = ["require", allow, "local-handler", ["add", OLD, ["lit", "Int", 100]]]
    run("init", file("model", m))
    check("binding" in run("start", "main", "R1", code=1), "effectful start bypassed binding")
    port, identity = server.server_address[1], server.identity
    bind = ["bind", "integrity-instance", identity, port, "idempotent"]
    for field, alternative in ((1, "elsewhere"), (2, "svc-" + "f" * 32),
                                (3, 1 if port != 1 else 2), (4, "manual")):
        run(*bind)
        altered = bind.copy()
        altered[field] = alternative
        check("immutable" in run(*altered, code=1), "binding mutation was accepted")
    run("start", "main", "R1")
    run("start", "other", "R1")
    charges = [{"order": "local-reject", "amount": 8}, {"order": "second", "amount": 3}]
    files = [file(f"charge-{i}", req) for i, req in enumerate(charges)]
    for i, path in enumerate(files):
        run("step", "main", i + 1, "pay", path)
    other = run("step", "other", 1, "pay", files[0])
    check("status=ok" in other, "second run could not reserve its own operation")
    ops = sorted(json.loads(run("ops", "main")), key=lambda o: o["position"])
    a, b = (o["id"] for o in ops)
    foreign = json.loads(run("ops", "other"))[0]["id"]
    check(len({a, b, foreign}) == 3, "operation namespace overlap")
    journal_before = run("journal", "main")
    state_before = run("state", "main")
    run("dispatch", "main", foreign, code=1)
    run("reconcile", "main", a, code=1)
    run("dispatch", "main", a, files[1], code=1)
    forged = {**CALLBACK, **charges[0], "operation": a}
    run("step", "main", 3, "receive", file("callback", forged), code=1)
    batch = [{"event": "pay", "input": charges[0]}, {"event": "receive", "input": forged}]
    run("batch", "main", file("batch", batch), code=1)
    check(run("journal", "main") == journal_before and run("state", "main") == state_before,
          "unauthorized input or partial batch changed the run")
    check(stats(server.path)["charges"] == stats(server.path)["queries"] == 0, "unexpected provider call")
    print("PASS owner binding, operation namespaces, forged callback and atomic batch rejection")

    ok = json.loads(run("dispatch", "main", b))
    check(ok["request"] == charges[1] and ok["status"] == "success", "wrong outcome for second order")
    before_failure = run("state", "main")
    check(before_failure == "109", "wrong state after out-of-order completion")
    failed = json.loads(run("dispatch", "main", a))
    check(failed["status"] == "success" and bool(failed["receipt"]) and
          "error=reject:local-handler " in failed["delivery"], "physical outcome or logical failure lost")
    check(run("state", "main") == before_failure, "rejected handler mutated logical state")
    check(json.loads(run("dispatch", "main", a)) == failed, "terminal outcome was recomputed")
    stored = json.loads(run("journal", "main"))
    last = stored[-1]
    check(last["operation"] == a and last["event"]["input"]["operation"] == a and
          last["event"]["input"]["order"] == "local-reject" and last["delivered"] and
          last["result"] == failed["delivery"], "incorrect correlation in journal")
    check(stats(server.path)["debits"] == stats(server.path)["charges"] == 2, "extra external call")
    check(run("replay", "main").startswith("match "), "honest fixture failed replay")
    print("PASS reverse-order completion, failed logical handler retains success, terminal deduplication")

    image = (project / "project.aura").read_bytes()
    copy = work / "fixture"
    copy.mkdir()
    destination = copy / "project.aura"
    key = f"run/main/j/{last['sequence']}"

    def update(original, **changes):
        return wire({**json.loads(original), **changes})

    mutations = [
        ("run/main/state", lambda _: "99"),
        ("run/main/op/" + a, lambda v: update(v, status="refused")),
        ("run/main/public/1", lambda _: "2"),
        ("run/main/revisionHash", lambda _: "0" * 64),
        (key, lambda v: update(v, source="query")),
        (key, lambda v: update(v, delivered=False)),
        (key, lambda v: update(v, operation=b)),
        (key, lambda v: update(v, status="success", receipt="")),
    ]
    for selected, change in mutations:
        destination.write_bytes(with_field(image, selected, change))
        result = run("replay", "main", code=1, location=copy)
        check(result.startswith("ERROR "), f"missing replay error for {selected}")
    check(stats(server.path)["charges"] == 2 and stats(server.path)["queries"] == 0, "replay reached provider")
    print(f"PASS replay rejects {len(mutations)} inconsistent fixture images; no additional provider traffic")

    run("step", "other", 2, "pay", files[1])
    pending = sorted(json.loads(run("ops", "other")), key=lambda o: o["position"])
    second = pending[1]["id"]
    run("dispatch", "other", foreign, code=83, crash="sent")
    check("match " in run("replay", "other"), "crash checkpoint not reproducible")
    run("step", "other", 3, "pay", files[1], code=1)
    run("dispatch", "other", second, code=1)
    run("reconcile", "other", second, code=1)
    check("status=ok" in run("step", "other", 1, "pay", files[0]), "public cached result unavailable")
    check(stats(server.path)["charges"] == 2 and stats(server.path)["queries"] == 0,
          "new action escaped interrupted dispatch guard")
    stale = json.loads(run("reconcile", "other", foreign))
    check(stale["status"] == "unknown" and stale["attempts"] == 1, "absent disambiguated as failure")
    check(json.loads(run("dispatch", "other", second))["status"] == "success",
          "unrelated operation blocked after durable recovery")
    check("match " in run("replay", "other"), "recovery checkpoint not reproducible")
    print("PASS interrupted send guards fresh inputs and dispatch until recovery; unknown permits unrelated work")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aura17-journal-") as folder:
        root = Path(folder)
        database = root / "provider.sqlite"
        service_id = initialize(database, "integrity", "idempotent")
        with Server(("127.0.0.1", 0), Handler) as demo:
            demo.path, demo.identity, demo.policy = database, service_id, "idempotent"
            worker = threading.Thread(target=demo.serve_forever, daemon=True)
            worker.start()
            try:
                exercise(binary, root, demo)
            finally:
                demo.shutdown()
                worker.join(timeout=5)
