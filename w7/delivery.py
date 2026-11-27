"""Content-addressed Core0 RC1 distribution with deterministic tar metadata and byte de-duplication."""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import zipfile
from w6.common import ROOT,need,parse,sha,wire
from w6.evidence import publish
from .runner import HERE
from .freeze import check

NAME="AURA-Core0-RC1"
DEST=HERE/"release"/(NAME+".tar.gz")
SUITES=("baseline","historical","corpus","corpus-types","corpus-storage-budget","mod","store","mutations","numeric",
        "stability","abi","abi-no-llvm","holdout","coverage","edges")


def source_files():
    # W6's independent attestation of W5 reads the historical witnesses, including retained ELF bytes.
    w5=parse((ROOT/"w5/manifest.json").read_bytes())
    paths=set(w5["filesSHA256"])
    paths.update(("aura","w5/manifest.json","w6/manifest.json"))
    for group in ("w1","w2","w3","w4","catalog","docs","fixtures","manifests","platform","schemas","oracle","spec","tests"):
        for p in (ROOT/group).rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:paths.add(p.relative_to(ROOT).as_posix())
    paths.update(p.name for p in ROOT.glob("W[0-6]_ACCEPTANCE.md"))
    # Include the exact historical W6 files needed to recheck its original seal offline.
    # The archived fault fixtures are data. They are never selected as executable subjects.
    paths.update(parse((ROOT/"w6/manifest.json").read_bytes())["files"])
    for rel in sorted(paths):
        yield rel,ROOT/rel
    for p in sorted(HERE.rglob("*")):
        if not p.is_file():continue
        rel=p.relative_to(HERE)
        if rel.parts[0]=="release" or "__pycache__" in rel.parts or p.suffix==".pyc":continue
        if rel.as_posix() in ("results/clean.json","results/clean-environment.json","results/clean-environment-setup.json","results/clean-installed.json"):continue
        yield "w7/"+rel.as_posix(),p


def inventory():
    builds=[]
    freeze=check()
    components={name:freeze["components"][name] for name in ("runner.py","oracle.py")}
    receipts={}
    for path in sorted((HERE/"artifacts").rglob("*.manifest.json")):
        m=parse(path.read_bytes())
        binary=path.with_name(path.name[:-len(".manifest.json")])
        need(binary.is_file() and sha(binary.read_bytes())==m["artifactHash"],"ArtifactIdentity",str(path))
        builds.append({"manifest":path.relative_to(HERE).as_posix(),"manifestHash":sha(path.read_bytes()),
                       **{k:m[k] for k in ("project","revision","root","sourceHash","sirHash","oirHash","mirHash","buildID","artifactHash")}})
    for path in sorted((HERE/"artifacts").rglob("*.w7.json")):
        raw=path.read_bytes()
        receipt=parse(raw)
        ident=receipt.pop("validationID")
        need(ident==sha(b"aura:w7:validation:1\0"+wire(receipt)),"ValidationIdentity",str(path))
        if receipt["status"]=="Accepted":
            need(receipt["components"]==components,"StaleOracle",str(path))
            binary=path.with_name(path.name[:-len(".w7.json")])
            need(receipt["artifactHash"]==sha(binary.read_bytes()) and
                 receipt["manifestHash"]==sha(Path(str(binary)+".manifest.json").read_bytes()) and
                 receipt["stages"].get("execution")=="Accepted" and receipt["observed"]==receipt["expected"],
                 "QualificationEvidence",str(path))
        receipts[path.relative_to(HERE).as_posix()]={"validationID":ident,"sha256":sha(raw),"status":receipt["status"]}
    embedded=parse((HERE/"results/edges.json").read_bytes())
    for name in ("loopZeroOrOne","crossModuleRecord"):
        case=embedded[name]
        bundle=case["bundle"]
        raw=base64.b64decode(bundle["data"],validate=True)
        need(sha(raw)==bundle["sha256"],"EmbeddedBundle",name)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            need({p:sha(z.read(p)) for p in z.namelist()}==bundle["files"],"EmbeddedFile",name)
            m=parse(z.read("program.manifest.json"))
            r=parse(z.read("program.w7.json"))
            v=r.pop("validationID")
            need(v==case["validationID"]==sha(b"aura:w7:validation:1\0"+wire(r)) and
                 r["components"]==components and r["status"]=="Accepted" and
                 m["artifactHash"]==r["artifactHash"]==bundle["files"]["program"] and
                 r["manifestHash"]==bundle["files"]["program.manifest.json"],"EmbeddedReceipt",name)
            prefix="results/edges.json#"+name+"/bundle/"
            builds.append({"manifest":prefix+"program.manifest.json","manifestHash":r["manifestHash"],
                           **{k:m[k] for k in ("project","revision","root","sourceHash","sirHash","oirHash","mirHash","buildID","artifactHash")}})
            receipts[prefix+"program.w7.json"]={"validationID":v,"sha256":bundle["files"]["program.w7.json"],"status":r["status"]}
    publish(HERE/"results/build-manifest.json",{"format":"AURA.Core0.BuildInventory/1","builds":builds})
    suites={}
    for name in SUITES:
        path=HERE/"results"/(name+".json")
        r=parse(path.read_bytes())
        if name!="corpus-types":need(r.get("status")=="Accepted","SuiteFailed",name)
        suites[name]={"file":path.relative_to(HERE).as_posix(),"sha256":sha(path.read_bytes())}
    publish(HERE/"results/validation-manifest.json",{"format":"AURA.Core0.Qualification/1","freezeID":freeze["freezeID"],
        "suites":suites,"programReceipts":receipts,"buildManifestHash":sha((HERE/"results/build-manifest.json").read_bytes()),
        "decisionScope":"hosted Linux x86_64; finite qualified corpus","sourceW6":freeze["components"]["w6/manifest.json"]})


def add(archive,name,data,mode,links):
    info=tarfile.TarInfo(NAME+"/"+name)
    info.mode=mode
    h=sha(data)
    deduplicate=any(part.endswith(".build") for part in Path(name).parts) or name.startswith("w6/results/evidence/")
    first=links.get((h,mode)) if deduplicate else None
    if first:
        info.type=tarfile.LNKTYPE
        info.linkname=first
        archive.addfile(info)
    else:
        info.size=len(data)
        archive.addfile(info,io.BytesIO(data))
        if deduplicate:links[h,mode]=info.name
    return h


def write_archive(path):
    seen={}; hashes={}; execs=[]
    with path.open("wb") as target,gzip.GzipFile(filename="",mode="wb",fileobj=target,mtime=0,compresslevel=6) as gz,tarfile.open(fileobj=gz,mode="w|") as tar:
        for name,p in source_files():
            data=p.read_bytes()
            mode=0o755 if data.startswith(b"\x7fELF") and int.from_bytes(data[16:18],"little")==2 or name in ("aura","w6/aura","w7/aura") else 0o644
            hashes[name]=add(tar,name,data,mode,seen)
            if mode==0o755:execs.append(name)
        release={"format":"AURA.Core0.Release/1","name":NAME,"target":"linux-x64/1","moduleProfile":"Mod/1",
                 "files":hashes,"executable":execs,"validationManifest":hashes["w7/results/validation-manifest.json"],
                 "uniqueFileBodies":len(set(hashes.values()))}
        add(tar,"RELEASE.json",wire(release),0o644,seen)
    return release


def unpack(archive,folder):
    with tarfile.open(archive,"r:gz") as t:
        for member in t.getmembers():
            parts=Path(member.name).parts
            need(parts and parts[0]==NAME and ".." not in parts and (member.isreg() or member.islnk()),"ArchiveMember",member.name)
        t.extractall(folder,filter="data")
    root=folder/NAME
    m=parse((root/"RELEASE.json").read_bytes())
    for path,h in m["files"].items():
        need(sha((root/path).read_bytes())==h,"ReleaseHash",path)
    return root,m


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("command",choices=("pack","verify"))
    a=ap.parse_args()
    DEST.parent.mkdir(exist_ok=True)
    if a.command=="pack":
        inventory()
        with tempfile.TemporaryDirectory() as d:
            stage=Path(d)/"first.tar.gz"
            m=write_archive(stage)
            again=Path(d)/"second.tar.gz"
            write_archive(again)
            raw=stage.read_bytes();digest=sha(raw)
            need(digest==sha(again.read_bytes()),"ArchiveReproducibility",DEST.name)
            temporary=DEST.with_suffix(".tmp")
            temporary.write_bytes(raw);temporary.replace(DEST)
            (DEST.parent/(NAME+".sha256")).write_text(digest[7:]+"  "+DEST.name+"\n")
            print(digest,len(m["files"]),len(raw),flush=True)
    else:
        with tempfile.TemporaryDirectory() as d:
            root,m=unpack(DEST,Path(d))
            print(sha(DEST.read_bytes()),len(m["files"]))


if __name__=="__main__":main()

