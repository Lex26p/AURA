"""Prepare one immutable pre-edit workspace for all O6 Q8 measurements on this host."""
from fcntl import flock, LOCK_EX
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
from tempfile import NamedTemporaryFile
from zipfile import ZipFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"tests/core1"))
from allocation_package import canonical, digest
from r16_suite import load, sha
from r17_suite import Session

BASE="3b5b941e8a1b80082f49373e765c8ee4aa7c0248"
SEED=Path("/tmp")/f"aura-o6-bench-{os.getuid()}-{BASE[:7]}"/"seed"
OUT=ROOT/"build/core1/o6/bench"
EVIDENCE=ROOT/"evidence/optimization"
R19=ROOT/"evidence/core1"


def save(path,data):
    raw=canonical(data)+b"\n"
    with NamedTemporaryFile(dir=path.parent,delete=False) as scratch:
        tmp=Path(scratch.name)
    try:
        tmp.write_bytes(raw)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def capture(folder,kind,variant):
    target=OUT/variant/kind
    target.mkdir(parents=True,exist_ok=True)
    sidecars=load(folder/"revision.json")["files"]
    for name,expected in sidecars.items():
        if Path(name).name!=name or sha(folder/(name+".json"))!=expected:
            raise ValueError("invalid revision sidecar "+name)
    for leaf in ("program","program.manifest.json","revision.json",*(k+".json" for k in sidecars)):
        shutil.copyfile(folder/leaf,target/leaf)
    shutil.copytree(folder/"program.build",target/"program.build",dirs_exist_ok=True)
    shutil.copytree(folder/"source",target/"source",dirs_exist_ok=True)


def backup(folder,archive):
    with NamedTemporaryFile(dir=archive.parent,delete=False) as scratch:
        tmp=Path(scratch.name)
    try:
        with tarfile.open(tmp,"w:gz",compresslevel=1) as output:
            output.add(folder,arcname=folder.name)
        tmp.replace(archive)
    finally:
        tmp.unlink(missing_ok=True)


def prepare():
    SEED.parent.mkdir(parents=True,exist_ok=True)
    with (SEED.parent/"prepare.lock").open("a+b") as gate:
        flock(gate,LOCK_EX)
        return prepare_seed()


def prepare_seed():
    historical=load(R19/"r19-ai.json")
    archive=R19/"r19-q8-products.zip"
    assert sha(archive)==load(R19/"r19-build-manifest.json")["archives"][archive.name]
    with ZipFile(archive) as z:
        assert digest(z.read("q8/program"))==historical["elf"]
    marker=SEED/"change.json"
    archive_path=OUT/"seed.tar.gz"
    archived=None
    origin=(SEED/"source/project.cj1").resolve()
    if archive_path.exists():
        with tarfile.open(archive_path,"r:gz") as saved:
            archived=json.load(saved.extractfile("seed/change.json"))
            revision=archived["baseRevision"].removeprefix("sha256:")
            saved_receipt=json.load(saved.extractfile(f"seed/workspace/revisions/{revision}/revision.json"))
            if Path(saved_receipt["origin"]).resolve()!=origin:
                raise ValueError(f"Exact Q8 replay requires the archived Linux UID and origin {saved_receipt['origin']}")
            if not marker.exists():
                saved.extractall(SEED.parent,filter="data")
    if marker.exists():
        data=load(marker)
        if archived is not None and archived!=data:
            raise ValueError(f"Q8 workspace marker differs from the saved seed in {archive_path}")
        receipt=load(SEED/"workspace/current/revision.json")
        if Path(receipt["origin"]).resolve()!=origin:
            raise ValueError(f"Exact Q8 replay requires the original Linux UID and origin {receipt['origin']}")
        assert (SEED/"workspace/current").resolve().name==data["baseRevision"].removeprefix("sha256:")
        assert sha(SEED/"workspace/current/program")==data["originalELF"]
        if not archive_path.exists():
            backup(SEED,archive_path)
        return data
    SEED.mkdir(parents=True,exist_ok=True)
    src=SEED/"source"
    src.mkdir(exist_ok=True)
    original=ROOT/historical["original"]
    source=src/"project.cj1"
    shutil.copyfile(original,source)
    for row in load(source)["modules"]:
        name=row["source"]
        shutil.copyfile(original.parent/name,src/name)
    session=Session(SEED,source)
    initial=session.call("Init",source=str(source))
    target=session.find("sumValues","function")
    caller=session.find("main","function")
    call,=session.call("Query",relation="calls",id=target["id"])["items"]
    add,=[op for op in session.ops(target) if op["name"]=="+"]
    changes=historical["changes"]
    changes[0]["target"]=initial["project"]
    changes[3].update(target=call["id"],expect={"hash":call["hash"]})
    changes[4]["target"]=add["id"]
    data={"baseRevision":session.rev,"originalELF":initial["artifactHash"],"changes":changes,
          "project":initial["project"],"caller":caller["id"],"supplier":target["id"],"call":call["id"],"add":add["id"],
          "reason":"Apply a handling unit to each received record","historicalArchive":sha(archive)}
    capture(session.directory,"original","base")
    save(marker,data)
    backup(SEED,archive_path)
    return data


if __name__=="__main__":
    data=prepare()
    print("Verified Q8",data["baseRevision"],data["originalELF"],SEED,flush=True)
