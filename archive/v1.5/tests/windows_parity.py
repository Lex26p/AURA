"""Optional WSL interoperability experiment with the shipped Windows V1.4 PE."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "v1.4" / "demo"


def windows_path(path):
    return subprocess.check_output(["wslpath", "-w", str(path)], text=True).strip()


def invoke(exe, args):
    env = dict(os.environ)
    env.pop("AURA_CRASH", None)
    reply = subprocess.run([str(exe), *map(str, args)], capture_output=True,
                           timeout=45, check=True, env=env)
    # The C++ console emits the host line ending. Preserve all other bytes.
    return reply.stdout.replace(b"\r\n", b"\n") if exe.suffix == ".exe" else reply.stdout


def same(left, right, where):
    if left != right:
        raise RuntimeError(f"Divergence at {where}: {str(left)[:300]} / {str(right)[:300]}")


def experiment(elf, pe, native, shared):
    win_project = shared / "windows-project"
    linux_project = native / "linux-project"
    win_root = windows_path(win_project)
    win_input = shared / "input.json"

    def both(*cmd, file=None):
        win = [win_root, *cmd]
        lin = [linux_project, *cmd]
        if file is not None:
            win.append(windows_path(file))
            lin.append(file)
        actual = invoke(elf, lin)
        same(actual, invoke(pe, win), cmd)
        return actual

    model = DEMO / "warehouse.json"
    both("init", file=model)
    count = 0
    for run in ("inventory", "orders", "numbers", "unicode"):
        both("start", run, "R1")
        if run == "unicode":
            sku = "Ёж/чай 🍵"
            events = [
                {"event": "create", "input": {"id": sku, "name": "Чай", "category": "飲料", "price": 13}},
                {"event": "receive", "input": {"id": sku, "qty": 3}},
                {"event": "issue", "input": {"id": sku, "qty": 4}},
                {"event": "find", "input": "飲料"},
                {"event": "score", "input": [3037000500]},
            ]
        else:
            events = json.loads((DEMO / f"{run}.json").read_bytes())
        for pos, event in enumerate(events, 1):
            win_input.write_text(json.dumps(event["input"], ensure_ascii=False), encoding="utf-8")
            receipt = both("step", run, str(pos), event["event"], file=win_input)
            if run == "unicode" and pos in (3, 5):
                expected = b"reject:no-stock" if pos == 3 else b"overflow"
                if b"status=error error=" + expected not in receipt:
                    raise RuntimeError(f"Expected negative case: {expected}, got {receipt}")
            both("state", run)
            count += 1
        print(both("replay", run).decode().strip())

    win_image = win_project / "project.aura"
    linux_image = linux_project / "project.aura"
    same(win_image.read_bytes(), linux_image.read_bytes(), "complete image")
    print(f"PASS {count} step receipts and {count} canonical checkpoints; identical closed images "
          f"sha256={hashlib.sha256(linux_image.read_bytes()).hexdigest()}")

    # Handoff uses copies of closed images, never two writers on the same path.
    to_linux = native / "from-windows"
    to_linux.mkdir()
    shutil.copyfile(win_image, to_linux / "project.aura")
    receipt = invoke(elf, [to_linux, "step", "unicode", "6", "total", write_zero(win_input)])
    if b"status=ok output=3 " not in receipt:
        raise RuntimeError(f"Unexpected continuation: {receipt}")
    to_win = shared / "from-linux"
    to_win.mkdir()
    shutil.copyfile(to_linux / "project.aura", to_win / "project.aura")
    win_replay = invoke(pe, [windows_path(to_win), "replay", "unicode"])
    same(win_replay, invoke(elf, [to_linux, "replay", "unicode"]), "replay after return")
    same(invoke(pe, [windows_path(to_win), "state", "unicode"]),
         invoke(elf, [to_linux, "state", "unicode"]), "state after return")
    print("PASS Windows -> Linux continuation -> Windows replay; " + win_replay.decode().strip())


def write_zero(path):
    path.write_bytes(b"0")
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--pe", type=Path, default=ROOT / "v1.4/bin/aura.exe")
    parser.add_argument("--windows-tmp", type=Path, required=True,
                        help="WSL path to a writable directory on the Windows volume")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="aura-handoff-") as native, \
            tempfile.TemporaryDirectory(prefix="aura-handoff-", dir=args.windows_tmp) as shared:
        experiment(args.elf.resolve(), args.pe.resolve(), Path(native), Path(shared))
