"""Rebuild the live author's candidate through the native local API on either OS."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import random
import re
import shutil
import subprocess
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
LIVE = ROOT / "evidence" / "ai"
DEMO = ROOT / "demo"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def check(exe, work):
    archive = LIVE / "project" / "project.aura"
    archive_sha = sha(archive.read_bytes())
    rows = [json.loads(line) for line in (LIVE / "history.jsonl").read_text(encoding="utf-8").splitlines()]
    model = json.loads((LIVE / "algorithm.json").read_bytes())
    template = json.loads((DEMO / "algorithm-template.json").read_bytes())
    goal = (DEMO / "algorithm-task.txt").read_text(encoding="utf-8").strip()
    require(not template["functions"] and set(template["events"]["aggregate"]) == {"input","result"},
            "expected empty author template")
    require(model["contract"] == template["contract"] and len(model["functions"]) >= 2,
            "missing split into user functions or changed owner contract")
    require(rows[0]["actor"] == "owner" and rows[0]["action"] == "OPEN", "missing owner task")
    opened = json.loads(rows[0]["result"])
    require(opened["base"] == "-" and opened["goal"] == goal and opened["contract"] == model["contract"],
            "wrong task, initial base or contract")
    project = work / "regenerated"
    env = dict(os.environ)
    env.pop("AURA_CRASH", None)

    def invoke(*args):
        result = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=70, env=env)
        if result.returncode:
            raise RuntimeError(f"kernel exited {result.returncode}: {result.stderr.decode('utf-8', 'replace')}")
        return result.stdout.decode("utf-8").replace("\r\n", "\n").rstrip("\n")

    invoke(project, "init-empty", DEMO / "algorithm-template.json")
    invoke(project, "session", "author", opened["provider"], goal)
    broker = subprocess.Popen([str(exe), str(project), "ai-serve", "author"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env)
    refusals, comparisons, analyses = [], [], []
    edited_after_failure = False
    approved = None
    try:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(broker.stdout.readline()), daemon=True).start()
        hello = ready.get(timeout=15).decode("ascii").strip()
        require(re.fullmatch("endpoint=ad16-[0-9a-f]{64}", hello), "missing broker")
        endpoint = hello.split("=", 1)[1]
        for row in rows[1:-1]:
            require(row["actor"] == opened["provider"], "unexpected additional owner action")
            action = row["action"]
            answer = invoke("--ai", endpoint, action)
            require(answer == row["result"].rstrip("\n"), "different answer to " + action.split(" ",1)[0])
            if action == "CHECK":
                if "SCENARIOS=FAIL" in answer and answer.endswith("REJECTED"):
                    refusals.append(answer)
                match = re.search(r"(?m)^READY candidate=([0-9a-f]{64})$", answer)
                approved = match.group(1) if match else None
            elif action.startswith(("DEFINE ", "BODY ", "NEXT ", "OUT ")) and answer.startswith("draft="):
                if refusals: edited_after_failure = True
                approved = None
            elif action == "ANALYZE" and answer.startswith("{"):
                analyses.append(json.loads(answer))
            elif action.startswith("COMPARE ") and answer.startswith("DIFFERENT"):
                comparisons.append(answer)
    finally:
        broker.kill()
        broker.communicate(timeout=12)

    require(edited_after_failure and comparisons and analyses and approved, "missing autonomous development evidence")
    require(any(fn["calls"] for fn in analyses[-1]["functions"].values()), "expected functions calling functions")
    require(any("iterate" in fn["operators"] for fn in analyses[-1]["functions"].values()), "expected bounded iteration")
    final = rows[-1]
    require(final == {"actor":"owner","action":"ADMIT " + approved,"result":"R1"}, "missing exact admission")
    invoke(project, "admit", "author", approved, "R1")
    wire = invoke(project, "inspect", "R1")
    require(json.loads(wire) == model, "accepted model differs from authored model")
    require(sha((project / "project.aura").read_bytes()) == archive_sha, "complete development history differs")
    # Re-open a copy of the reference image to exercise persistence separately.
    imported = work / "imported"
    imported.mkdir()
    shutil.copyfile(archive, imported / "project.aura")
    require(invoke(imported, "inspect", "R1") == wire, "archived revision differs")

    rng = random.Random(int(sha(wire.encode()), 16))
    samples = []
    expected = {"gcdSum":0, "nonzero":0}
    for b in range(15):
        enabled = b % 4 != 1
        pairs = []
        for _ in range(17):
            left, right = rng.randrange(10000000), rng.randrange(10000000)
            pairs.append({"left":left if enabled else -left, "right":right})
            if enabled:
                g = math.gcd(left, right)
                expected["gcdSum"] += g
                expected["nonzero"] += int(g > 0)
        samples.append({"enabled":enabled,"pairs":pairs})
    receipts = []
    run = "unseen"
    for root in (project, imported):
        invoke(root, "start", run, "R1")
        actual = []
        pairs = [
            ({"maxSteps":128,"batches":samples}, expected),
            ({"maxSteps":0,"batches":[{"enabled":True,"pairs":[{"left":10,"right":6}]}]}, "iteration-limit"),
            ({"maxSteps":2,"batches":[{"enabled":True,"pairs":[{"left":-1,"right":0}]}]}, "reject:negative"),
            ({"maxSteps":0,"batches":[]}, {"gcdSum":0,"nonzero":0}),
        ]
        for pos, (value, result) in enumerate(pairs, 1):
            path = work / "input.json"
            path.write_text(compact(value), encoding="utf-8")
            receipt = invoke(root, "step", run, pos, "aggregate", path)
            if isinstance(result, str):
                require(f"status=error error={result} " in receipt, receipt)
            else:
                response = re.search(r" status=ok output=(.*) state-sha256=", receipt)
                require(response and json.loads(response.group(1)) == result, receipt)
            actual.append(receipt)
        require(json.loads(invoke(root,"state",run)) == {"processed":2}, "incorrect atomic state")
        actual.append(invoke(root,"replay",run))
        if receipts: require(receipts == actual, "regenerated and imported histories diverge")
        receipts = actual
    require(sha(archive.read_bytes()) == archive_sha, "source evidence changed")
    print("PASS real author transcript reconstructed; counterexample, correction, comparison and immutable admission")
    print("candidate="+approved+" archive-sha256="+archive_sha)
    print("PASS 255 fresh input pairs; independent gcd oracle", compact(expected))
    for receipt in receipts: print(receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura16-ai-") as temp:
        check(args.exe.resolve(), Path(temp))
