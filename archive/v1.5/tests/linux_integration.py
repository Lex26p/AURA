"""Run native Linux acceptance against the checked-in AURA V1.4 reference data."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile


def require(condition, detail):
    if not condition:
        raise AssertionError(detail)


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return path


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Kernel:
    def __init__(self, executable, work):
        self.exe = executable
        self.env = dict(os.environ)
        self.env.pop("AURA_CRASH", None)
        runtime = work / "runtime"
        runtime.mkdir(mode=0o700)
        self.env["XDG_RUNTIME_DIR"] = str(runtime)

    def run(self, *parts, code=0, crash=None):
        env = self.env if crash is None else {**self.env, "AURA_CRASH": crash}
        result = subprocess.run([self.exe, *parts], capture_output=True, env=env, timeout=30)
        if result.returncode != code:
            # Endpoints are bearer tokens and must stay out of logs.
            diagnostic = (result.stderr + result.stdout).decode("utf-8", errors="replace")
            diagnostic = re.sub(r"ad14-[a-f0-9]{64}", "<session>", diagnostic)
            raise AssertionError(f"Expected exit {code}, got {result.returncode}: {diagnostic}")
        return result.stdout.decode("utf-8").removesuffix("\n")

    @contextmanager
    def session(self, project, sid):
        with subprocess.Popen([self.exe, project, "ai-serve", sid], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                require(select.select([server.stdout], [], [], 10)[0], "No broker greeting")
                greeting = server.stdout.readline().decode("ascii")
                match = re.fullmatch(r"endpoint=(ad14-[0-9a-f]{64})\n", greeting)
                require(match, "Invalid broker greeting")
                yield lambda line: self.run("--ai", match[1], line)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def warehouse(kernel, fixtures, work):
    project = work / "Склад Linux"
    demo = fixtures / "demo"
    model = demo / "warehouse.json"
    verify = kernel.run(project, "verify", model)
    for line in ("STRUCTURE=PASS", "TYPES=PASS", "SCENARIOS=PASS cases=5 steps=37",
                 'PROVED preserves event="score" field="products"'):
        require(line in verify, f"Missing assessment: {line}")
    kernel.run(project, "init", model)
    reference = (fixtures / "evidence/tests/transcript.txt").read_text(encoding="utf-8").splitlines()
    for run, expected in (("inventory", 8), ("orders", 170), ("numbers", 1010)):
        events = demo / f"{run}.json"
        kernel.run(project, "start", run, "R1")
        answer = kernel.run(project, "batch", run, events, "1")
        prefix = f"position={len(read(events))} status=ok output={expected} state-sha256="
        require(answer.startswith(prefix) and answer in reference, f"{run} differs from Windows")
        state = kernel.run(project, "state", run)
        require(answer == prefix + sha(state.encode()), f"Checkpoint differs for {run}")
        replay = kernel.run(project, "replay", run)
        require(replay.endswith("state-sha256=" + sha(state.encode())), "Bad replay")
        print(f"PASS {run}: Windows receipt matches exactly; {answer}")

    # Generate product IDs with both composed and decomposed Unicode at execution time.
    prefix = work.name
    keys = [f"{prefix}/товар_{i}_{'é' if i % 2 else 'é'}" for i in range(1, 129)]
    history = []
    for i, key in enumerate(keys, 1):
        history.append({"event": "create", "input": {"id": key, "name": key, "category": "сырьё", "price": i * 3}})
        history.append({"event": "receive", "input": {"id": key, "qty": i}})
    history.append({"event": "total", "input": 0})
    events = dump(work / "bulk.json", history)
    snapshots = []
    for run in ("first", "second"):
        kernel.run(project, "start", run, "R1")
        receipt = kernel.run(project, "batch", run, events, "1")
        require("position=257 status=ok output=8256 " in receipt, "Bad total")
        require("steps=257 " in kernel.run(project, "replay", run), "Bulk replay failed")
        snapshots.append(kernel.run(project, "state", run))
    products = json.loads(snapshots[0])["products"]
    require(len(products) == len(keys) and snapshots[0] == snapshots[1], "Bulk runs diverge")
    for i, key in enumerate(keys, 1):
        require(products[key]["stock"] == i and products[key]["price"] == i * 3, f"Incorrect record {i}")
    print("PASS 128 generated Unicode product IDs, 257 events, total 8256; two fresh runs and replays agree")


def recovery(kernel, fixtures, work):
    project = work / "durability"
    kernel.run(project, "init", fixtures / "demo/warehouse.json")
    kernel.run(project, "start", "journal", "R1")
    image = project / "project.aura"
    before = image.read_bytes()
    card = {"id": "new", "name": "Ёж", "category": "продукт", "price": 11}
    step = (project, "step", "journal", "1", "create", dump(work / "card.json", card))
    kernel.run(*step, crash="before", code=81)
    require(image.read_bytes() == before, "Pre-publication crash changed published bytes")
    require("steps=0 " in kernel.run(project, "replay", "journal"), "Ghost event")
    kernel.run(*step, crash="after", code=82)
    after = image.read_bytes()
    require(after != before and image.is_file(), "Published image missing")
    require(json.loads(kernel.run(project, "state", "journal"))["products"]["new"]["price"] == 11,
            "Published product missing after restart")
    require("position=1 status=ok" in kernel.run(*step), "Lost receipt")
    require(after == image.read_bytes(), "Position retry duplicated a committed change")
    dump(step[-1], {**card, "price": 12})
    kernel.run(*step, code=1)
    with (project / "writer.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        kernel.run(project, "replay", "journal", code=1)
    require(after == image.read_bytes(), "Failed operation changed published image")
    require("steps=1 " in kernel.run(project, "replay", "journal"), "Lock release failed")
    damaged = work / "damaged-copy"
    damaged.mkdir()
    data = bytearray(after)
    data[-1] ^= 1
    (damaged / "project.aura").write_bytes(data)
    kernel.run(damaged, "head", code=1)
    require((damaged / "project.aura").read_bytes() == data, "Damaged file was rewritten")
    print("PASS pre/post-publication crashes (81/82), conflict and receipt retry, flock exclusion/release, CRC refusal")


def archive(kernel, fixtures, work):
    live = fixtures / "evidence/live"
    windows_image = (live / "project/project.aura").read_bytes()
    imported = work / "windows-import"
    imported.mkdir()
    (imported / "project.aura").write_bytes(windows_image)
    project = work / "linux-created"
    kernel.run(project, "init-empty", fixtures / "demo/analytics-template.json")
    for sid, rev in (("assembly", "R1"), ("improve", "R2")):
        lines = (live / f"{sid}.jsonl").read_text(encoding="utf-8").splitlines()
        rows = [json.loads(line) for line in lines]
        require(rows[0]["action"] == "OPEN" and rows[0]["actor"] == "owner", "Missing owner policy")
        instruction = json.loads(rows[0]["result"])
        policy_file = [fixtures / "demo/analytics-c2.json"] if rev == "R2" else []
        kernel.run(project, "session", sid, instruction["provider"], instruction["goal"], *policy_file)
        with kernel.session(project, sid) as send:
            for row in rows[1:-1]:
                require(row["actor"] == instruction["provider"], "Unexpected actor")
                require(send(row["action"]) == row["result"], f"Linux development reply differs for {sid}")
        receipt = rows[-1]
        require(receipt["actor"] == "owner" and receipt["result"] == rev, "Missing owner admission")
        action, candidate = receipt["action"].split()
        require(action == "ADMIT", "Expected owner ADMIT")
        kernel.run(project, "admit", sid, candidate, rev)
        require(kernel.run(project, "history", sid).splitlines() == lines, "Changed audit history")
        model = kernel.run(project, "inspect", rev)
        require(model == kernel.run(imported, "inspect", rev), "Published models differ")
        require(json.loads(model) == read(live / f"{rev}.json"), "Wrong published model")
        require("SCENARIOS=PASS" in kernel.run(project, "verify", live / f"{rev}.json"), "Recheck failed")

    golden = (live / "runs.txt").read_text(encoding="utf-8").splitlines()
    for rev in ("R1", "R2"):
        run = "sample-" + rev
        for cmd, args in (("start", [rev]), ("step", ["1", "score", fixtures / "demo/new-values.json"]),
                          ("state", []), ("replay", [])):
            actual = kernel.run(project, cmd, run, *args)
            require(f"{cmd} {run}  {actual}" in golden, f"Windows {cmd} differs for {rev}")
        require(kernel.run(imported, "replay", run) == actual, "Imported Windows run diverged")
    require(windows_image == (imported / "project.aura").read_bytes(), "Imported image changed")
    require(windows_image == (project / "project.aura").read_bytes(), "Whole project differs between platforms")
    print("PASS Windows archive read/replayed; Linux replay of recorded AI proposals, rejection, correction,"
          " approvals and runs reproduced every reply and the complete byte-identical project")
    print(f"Windows = Linux project.aura: {len(windows_image)} bytes; SHA-256 {sha(windows_image)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--fixtures", type=Path, default=Path(__file__).resolve().parents[2] / "v1.4")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura15-linux-") as directory:
        work = Path(directory)
        executable = args.executable.resolve(strict=True)
        kernel = Kernel(executable, work)
        print(f"Executable SHA-256 {sha(executable.read_bytes())}")
        for group in (warehouse, recovery, archive):
            group(kernel, args.fixtures.resolve(), work)
    print("PASS Linux integration")


if __name__ == "__main__":
    main()
