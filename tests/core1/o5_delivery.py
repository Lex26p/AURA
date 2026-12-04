"""Package or independently verify O5 inputs, products, controls and measurements."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import check, digest, write_archive
from o5_products import BASE, DEST, EVIDENCE, EXAMPLES, OUT, PRODUCTION, ROOT, SOURCES, load, save, sha
from o5_q4_cost import COUNTS, EXPECTED, VALUES, distribution
from r15_scheduler import qualify_archive
from r19_delivery import checksums, inspect_product


BUNDLE = DEST/"o5-products.zip"
INDEX = DEST/"o5-build-manifest.json"
RECEIPTS = ("base-contracts","base-rss","primitives","q4-cost","q4-trace","r6","r6-controls")


def package():
    files={}
    for name in SOURCES:
        folder=OUT/"base"/name
        for file in ("program","program.manifest.json","product.json"):
            files[f"{name}/{file}"]=(folder/file).read_bytes()
        for part in load(folder/"program.manifest.json")["intermediates"]:
            key=f"{name}/program.build/{part}"
            files[key]=(folder/"program.build"/part).read_bytes()
    write_archive(BUNDLE,files)


def qualified_products():
    products={}
    with ZipFile(BUNDLE) as bundle, TemporaryDirectory(prefix="aura-o5-verify-") as tmp:
        checksums(bundle)
        stage=Path(tmp)
        for name,source in SOURCES.items():
            receipt=json.loads(bundle.read(f"{name}/product.json"))
            item=inspect_product(bundle,name,receipt["elf"],receipt["buildID"])
            check(item["manifest"]==receipt["manifest"] and receipt["verified"]["status"]=="Accepted",name)
            check(receipt["verified"]["buildID"]==item["buildID"] and
                  receipt["verified"]["artifactHash"]==item["elf"],name)
            for key,expected in receipt["sourceFiles"].items():
                check(sha(EXAMPLES/(source if key=="project" else key))==expected,key)
            old=receipt["historical"]
            old_file=EVIDENCE/old["archive"]
            check(sha(old_file)==old["archiveHash"],old_file)
            with ZipFile(old_file) as archived:
                check(digest(archived.read(old["entry"]))==old["elf"]==item["elf"],name+" historical ELF")
            exe=stage/name
            exe.write_bytes(bundle.read(item["elfPath"]))
            exe.chmod(0o755)
            if name=="q4":
                for n in COUNTS:
                    p=subprocess.run([exe],input=struct.pack("<9Q",n,*VALUES),capture_output=True,
                                     check=True,timeout=20)
                    check(p.stdout==struct.pack(f"<{len(EXPECTED)}Q",*EXPECTED) and not p.stderr,n)
            else:
                check(qualify_archive(exe,stage)["validated"],name)
            products[name]={**item,"historical":old,"ranAfterExtraction":True}
    return products


def audit():
    products=qualified_products()
    subprocess.run(["git","diff","--quiet",BASE,"--",*PRODUCTION,"evidence/core1",
                    "evidence/optimization/o2*","evidence/optimization/o3*","evidence/optimization/o4*"],
                   cwd=ROOT,check=True)
    paths={name:DEST/f"o5-{name}.json" for name in RECEIPTS}
    data={name:load(path) for name,path in paths.items()}
    cost=data["q4-cost"]
    trace=data["q4-trace"]
    for kind in SOURCES:
        check("sha256:"+trace[kind]["stockSHA256"]==products[kind]["elf"] and
              trace[kind]["identicalUninstrumentedRelink"],kind+" observed build")
        check([run["workers"] for run in trace[kind]["runs"]]==list(COUNTS),kind+" widths")
    for name,value in trace["sources"].items():
        check(sha(ROOT/"research/optimization/o5"/name)=="sha256:"+value,name)
    check(cost["products"]["base"]["elf"]==data["base-rss"]["elf"]==products["q4"]["elf"],"measured Q4")
    check(data["base-contracts"]["r15Elf"]==products["r15"]["elf"],"qualified scheduler")
    for n in map(str,COUNTS):
        rows=cost["runs"][n]
        check(len(rows)==4 and all(r["order"]==["base","base"] and len(r["samples"])==2 for r in rows),n)
        samples=[s for r in rows for s in r["samples"]]
        for key in samples[0]:
            check(distribution([s[key] for s in samples])==cost["summary"][n]["base"][key],(n,key))
        check(data["base-rss"]["vmHwmKiB"][n]>0,n)
    check(data["base-contracts"]["teamObject"]==data["primitives"]["provider"]["objects"]["execution-workers.o"],
          "provider identity")
    r6=data["r6"]
    check(r6["baseRevision"]==BASE and data["r6-controls"]["runtimeObject"]==r6["build"]["runtimeObjects"]["plain"],
          "R6 object")
    for name,value in r6["build"]["runtime"].items():
        check(sha(ROOT/"runtime"/name)==value,name)
    for name,value in {**r6["harness"],**data["primitives"]["provider"]["scripts"]}.items():
        check(sha(ROOT/"research/optimization/o5"/name)==value,name)
    previous=[DEST/f"o{n}-build-manifest.json" for n in (2,3,4)]+[DEST/"o4-measurements.json"]
    helpers=sorted((ROOT/"tests/core1").glob("o5_*"))+sorted((ROOT/"research/optimization/o5").glob("*"))
    tools={p.relative_to(ROOT).as_posix():sha(p) for p in helpers if p.is_file() and p.suffix in (".py",".c",".h")}
    return {"format":"AURA.O5.Delivery/1","baseline":BASE,"target":"linux-x86_64-sysv",
            "archive":sha(BUNDLE),"products":products,"receipts":{p.name:sha(p) for p in paths.values()},
            "observers":tools,"previous":{p.name:sha(p) for p in previous},"runtimeChange":False}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",action="store_true")
    publish=parser.parse_args().publish
    if publish:
        package()
    result=audit()
    if publish:
        save(INDEX,result)
    else:
        check(result==load(INDEX),"published manifest")
    print("Verified archive, both extracted Linux executables, Build IDs, measurements and source identities.")
