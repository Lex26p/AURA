"""Build and independently verify the two existing scheduler programs for O5."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile

from allocation_package import canonical, digest
from r16_suite import EVIDENCE, ROOT, cli, load, sha


BASE = "0364d1cc160c3415df827ab0d169978e5ae27334"
PRODUCTION = ("aura","native","runtime","catalog","manifests","schemas","spec","tools","examples")
OUT = ROOT/"build/core1/o5"
DEST = ROOT/"evidence/optimization"
EXAMPLES = ROOT/"examples/process-scheduler"
SOURCES = {"q4":"squares-project.cj1","r15":"project.cj1"}


def save(path,obj):
    path.write_bytes(canonical(obj)+b"\n")


def build(variant,name):
    source = EXAMPLES/SOURCES[name]
    root = OUT/variant/name
    root.mkdir(parents=True,exist_ok=True)
    image = root/"program"
    built = cli("build",source,"--output",image)
    receipt = cli("verify",image,"--source",source,"--build-id",built["buildID"])
    manifest = load(root/"program.manifest.json")
    assert sha(image)==built["artifactHash"]==receipt["artifactHash"]==manifest["artifactHash"]
    archive,member,pin = (
        ("r19-q4-products.zip","q4/program",load(EVIDENCE/"r19-workers.json")["archive"])
        if name=="q4" else ("r15-products.zip","scheduler/program",load(EVIDENCE/"r15-build-manifest.json")["archive"]))
    assert sha(EVIDENCE/archive)==pin
    with ZipFile(EVIDENCE/archive) as z:
        previous = digest(z.read(member))
    result = {"source":source.relative_to(ROOT).as_posix(),"sourceFiles":manifest["sourceFiles"],
              "elf":sha(image),"buildID":manifest["buildID"],"manifest":sha(root/"program.manifest.json"),
              "verified":receipt,"historical":{"archive":archive,"archiveHash":pin,"entry":member,"elf":previous}}
    save(root/"product.json",result)
    print(variant,name,receipt["status"],result["elf"],flush=True)
    return result


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    args=parser.parse_args()
    if args.variant=="base":
        subprocess.run(["git","diff","--quiet",BASE,"--",*PRODUCTION],cwd=ROOT,check=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda name:build(args.variant,name),SOURCES))
