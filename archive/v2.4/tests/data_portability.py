"""Produce a deterministic task tracker export or inspect one copied from the other OS."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "demo" / "projects"

def invoke(exe, directory, *args):
    return subprocess.check_output([exe,directory,*args],encoding="utf-8",timeout=60).strip()

def verify(exe, snapshot):
    audit=json.loads(invoke(exe,snapshot,"d-audit"))
    repeat=json.loads(invoke(exe,snapshot,"d-replay"))
    if audit["stateHash"]!=repeat["stateHash"] or audit["head"]!=repeat["head"]:
        raise ValueError("offline validation and replay disagree")
    plan=json.loads(invoke(exe,snapshot,"d-call","R1","projectTasks",MODEL/"project-input.json","query"))
    if len(plan["rows"])!=3:
        raise ValueError("missing linked project tasks")
    return {"audit":audit,"replay":repeat,"query":plan}

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("exe",type=Path)
    cli.add_argument("mode",choices=("create","verify"))
    cli.add_argument("snapshot",type=Path)
    args=cli.parse_args()
    exe=args.exe.resolve(strict=True)
    if args.mode=="create":
        with tempfile.TemporaryDirectory(prefix="aura-data-export-") as tmp:
            project=Path(tmp)/"live"
            invoke(exe,project,"new")
            invoke(exe,project,"d-init",MODEL/"schema.json")
            invoke(exe,project,"init",MODEL/"application.json")
            for change in ("01-team","02-schedule","03-work"):
                invoke(exe,project,"d-tx",MODEL/(change+".json"))
            invoke(exe,project,"d-call","R1","inviteMember",MODEL/"invite-input.json","tx")
            invoke(exe,project,"export-offline",args.snapshot.resolve())
    print(json.dumps(verify(exe,args.snapshot),sort_keys=True,separators=(",",":")))

if __name__=="__main__":
    main()
