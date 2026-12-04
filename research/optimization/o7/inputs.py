"""Restore the pinned O7 input products. All extracted files are disposable."""
import json
from functools import lru_cache
from pathlib import Path
from platform import freedesktop_os_release, machine, python_version, release
import shutil
import subprocess
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT/"build/core1/o7"
DEST = ROOT/"evidence/optimization"
CORE = ROOT/"evidence/core1"
BASE = "a43a61833c7acbc63077418c9afd54081ed27c85"
sys.path.insert(0,str(ROOT/"tests/core1"))
from allocation_package import canonical, check, check_build_id, digest
from o6_delivery import git_sources
from r19_delivery import checksums


def load(path):
    return json.loads(path.read_bytes())


def sha(path):
    return digest(path.read_bytes())


def save(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(canonical(data)+b"\n")


def selections():
    o3=load(DEST/"o3-build-manifest.json")
    o5=load(DEST/"o5-build-manifest.json")
    r19=load(CORE/"r19-build-manifest.json")
    yield "q1",DEST/o3["archive"],o3["sha256"],"candidate/q1",o3["products"]["candidate/q1"]
    yield "q4",DEST/"o5-products.zip",o5["archive"],"q4",o5["products"]["q4"]
    for label,key in (("q2","Q2"),("q5","Q5"),("q7-old","Q7/old"),("q7-updated","Q7/updated")):
        product=r19["products"][key]
        archive=product["archive"]
        yield label,CORE/archive,r19["archives"][archive],product["elfPath"].rsplit("/",1)[0],product


@lru_cache(maxsize=None)
def historical_sources(ref,paths):
    return git_sources(ref,paths)


def restore():
    products={}
    for label,archive,archive_hash,prefix,entry in selections():
        check(sha(archive)==archive_hash,archive)
        folder=OUT/"inputs"/label
        with ZipFile(archive) as bundle:
            checksums(bundle)
            manifest_raw=bundle.read(prefix+"/program.manifest.json")
            manifest=json.loads(manifest_raw)
            check_build_id(manifest,b"aura:core1-program:build:1\0")
            check(entry["buildID"]==manifest["buildID"] and entry["manifest"]==digest(manifest_raw),label)
            check(entry["elf"]==manifest["artifactHash"]==digest(bundle.read(prefix+"/program")),label)
            for name,pin in manifest["intermediates"].items():
                check(digest(bundle.read(prefix+"/program.build/"+name))==pin,name)
            producer={"q1":load(DEST/"o3-build-manifest.json")["release"],
                      "q4":load(DEST/"o5-build-manifest.json")["baseline"]}.get(
                          label,"e6276281428144145a23aea98d37b99aa4fdf428")
            pins=json.loads(bundle.read(prefix+"/program.build/provenance.json"))["environment"]["repo"]
            check(historical_sources(producer,tuple(sorted(pins)))==pins,label+" historical producer")
            names=[n for n in bundle.namelist() if n.startswith(prefix+"/")]
            for member in names:
                leaf=member.removeprefix(prefix+"/")
                target=folder/leaf
                check(target.resolve().is_relative_to(folder.resolve()),member)
                target.parent.mkdir(parents=True,exist_ok=True)
                raw=bundle.read(member)
                if not target.exists() or target.read_bytes()!=raw:
                    target.write_bytes(raw)
            (folder/"program").chmod(0o755)
        products[label]={"archive":archive.relative_to(ROOT).as_posix(),"archiveHash":archive_hash,
                         "archiveBytes":archive.stat().st_size,"prefix":prefix,"elf":entry["elf"],
                         "producer":producer,"buildID":entry["buildID"],"manifest":entry["manifest"]}
    return products


def host():
    tools={}
    for name in ("as","ld","gcc","readelf","objdump","objcopy","strip"):
        path=Path(shutil.which(name)).resolve(strict=True)
        version=subprocess.check_output([path,"--version"],text=True).splitlines()[0]
        tools[name]={"path":str(path),"version":version,"sha256":sha(path)}
    return {"os":freedesktop_os_release()["PRETTY_NAME"],"kernel":release(),"arch":machine(),
            "python":python_version(),"tools":tools}


if __name__=="__main__":
    inputs=restore()
    save(DEST/"o7-inputs.json",{"base":BASE,"products":inputs,"host":host()})
    print("Restored",", ".join(inputs))
