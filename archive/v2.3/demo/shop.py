"""Initialize a persistent local shop and operate it using the native AURA owner CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SYSTEM="windows" if os.name=="nt" else "linux"
SUFFIX=".exe" if os.name=="nt" else ""
BIN=ROOT/"bin"/SYSTEM
APP="shop"


def invoke(directory,*args):
    return subprocess.run([BIN/("aura"+SUFFIX),directory/"project",*args],check=True)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory",type=Path,help="local deployment directory")
    commands=cli.add_subparsers(dest="cmd",required=True)
    initialize=commands.add_parser("init")
    initialize.add_argument("--late-key",type=Path,metavar="NEW_PRIVATE_KEY",
                            help="start the delayed provider and enroll a new owner key outside the deployment")
    for cmd in ("serve","pause","resume","stop","status","results","replay","obligations","audit"):
        commands.add_parser(cmd)
    order=commands.add_parser("order")
    order.add_argument("serial",type=int)
    order.add_argument("id")
    order.add_argument("sku")
    order.add_argument("qty",type=int)
    close=commands.add_parser("archive-order")
    close.add_argument("serial",type=int)
    close.add_argument("id")
    rotate=commands.add_parser("rotate")
    rotate.add_argument("archive",type=Path)
    for cmd in ("case","query","reveal"):
        sub=commands.add_parser(cmd)
        sub.add_argument("operation")
        if cmd=="query":
            sub.add_argument("attempt")
    commands.add_parser("drain")
    a=cli.parse_args()
    w=a.directory.resolve()
    if a.cmd=="init":
        # Require a new deployment directory so an existing ledger can never be overwritten.
        private=a.late_key.resolve() if a.late_key else None
        if private and (w==private or w in private.parents):
            cli.error("choose a private key path outside the shop directory")
        w.mkdir(parents=True,exist_ok=False)
        worker=(BIN/"fixtures"/("aura-payment-delayed"+SUFFIX) if private else BIN/"adapters"/("aura-payment"+SUFFIX))
        config={"executable":str(worker),"sha256":hashlib.sha256(worker.read_bytes()).hexdigest(),
                "timeoutMs":5000,"memoryMiB":64,"cpuSeconds":4,"maxProcesses":1}
        (w/"installation.json").write_text(json.dumps(config),encoding="utf-8")
        invoke(w,"new")
        invoke(w,"register",ROOT/"demo/pay-manifest.json",w/"installation.json")
        invoke(w,"init",ROOT/"demo/shop23.json")
        invoke(w,"deploy","shop-demo")
        if private:
            public=w/"owner-public.json"
            subprocess.run([BIN/("aura"+SUFFIX),"--owner-key",private,public],check=True)
            invoke(w,"owner-bind","shop-owner",public)
        ledger=w/"payments.bin"
        ledger.touch(exist_ok=False)
        (w/"grant.json").write_text(json.dumps({"resource":str(ledger),"allowWrite":True,"maxBytes":4096}),encoding="utf-8")
        invoke(w,"grant","R1","payment",w/"grant.json")
        invoke(w,"s-start",APP,"R1")
    elif a.cmd in ("order","archive-order"):
        entry="archive" if a.cmd=="archive-order" else "order"
        value=a.id if entry=="archive" else {"id":a.id,"sku":a.sku,"qty":a.qty}
        # Independent submitters must never overwrite each other's request file.
        with tempfile.TemporaryDirectory(prefix="aura-shop-input-") as scratch:
            path=Path(scratch)/"input.json"
            path.write_text(json.dumps(value,ensure_ascii=False),encoding="utf-8")
            invoke(w,"s-submit",APP,"user",str(a.serial),entry,path)
    elif a.cmd=="reveal":
        from release_receipt import publish
        print(json.dumps(publish(w/"payments.bin",a.operation),sort_keys=True))
    elif a.cmd in ("case","query"):
        invoke(w,"b-"+a.cmd,APP,a.operation,*([a.attempt] if a.cmd=="query" else []))
    elif a.cmd=="audit":
        invoke(w,"b-audit",APP)
    elif a.cmd=="rotate":
        invoke(w,"s-rotate",APP,a.archive.resolve())
    else:
        invoke(w,"s-"+a.cmd,APP)


if __name__=="__main__":
    main()
