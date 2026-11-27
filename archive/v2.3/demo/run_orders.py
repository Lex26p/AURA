"""Create a fresh local Orders project and show its published business results."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return path


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory", type=Path, help="a new directory on a supported local filesystem")
    args=cli.parse_args()
    work=args.directory.resolve()
    work.mkdir(parents=True, exist_ok=False)
    system="windows" if os.name=="nt" else "linux"
    ext=".exe" if os.name=="nt" else ""
    binaries=ROOT/"bin"/system
    exe=binaries/("aura"+ext)
    project=work/"project"
    def run(*words):
        return subprocess.check_output([exe,project,*words],text=True,encoding="utf-8").strip()
    run("new")
    for descriptor,worker in (("db","aura-record-db"),("file","aura-file-reader")):
        worker=binaries/"adapters"/(worker+ext)
        config={"executable":str(worker),"sha256":hashlib.sha256(worker.read_bytes()).hexdigest(),
                "maxProcesses":2,"memoryMiB":64,"cpuSeconds":4,"timeoutMs":5000}
        run("register",ROOT/"demo"/(descriptor+"-manifest.json"),write(work/(descriptor+"-install.json"),config))
    run("init",ROOT/"demo/orders.json")
    run("deploy","orders-demo")
    document=work/"policy.txt"
    document.write_bytes(b"OPEN")
    database=work/"inventory.bin"
    database.touch(exist_ok=False)
    for alias,resource,can_write in (("policyFile",document,False),("inventory",database,False),("seed",database,True)):
        run("grant","R1",alias,write(work/(alias+"-grant.json"),{"resource":str(resource),"allowWrite":can_write,"maxBytes":4096}))
    run("p-prepare","batch","R1")
    run("p-execute","batch")
    result=json.loads(run("p-results","batch"))
    for row in result["published"]:
        print(row["task"], row["status"], json.dumps(row["delivery"],ensure_ascii=False))
    print(json.dumps(result["state"],indent=2,ensure_ascii=False))
    print(run("p-replay","batch"))
    if result["oracle"]["status"]!="pass":
        raise SystemExit("owner expectation was not met")


if __name__=="__main__":
    main()
