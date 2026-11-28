"""Publish validated bytes atomically per file and clean only compiler-owned outputs."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import tempfile

from .support import Fault, bounded, check, parse, sha, wire

STAMP=".aura-w5"
NAME=re.compile(r"(?:module\.(?:sir|oir|mir|o|s)|(?:unit[0-9]{4,}|start)\.[os]|sources\.json|core0\.ld|link\.map|(?:disassembly|readelf)\.txt|elf-validation\.json)\Z")


def locations(output):
    return output.with_name(output.name+".build"),output.with_name(output.name+".manifest.json")


@contextmanager
def locked(parent):
    fd=os.open(parent,os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def atomic(path,raw,mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        temp=Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(),mode)
            os.fsync(stream.fileno())
            os.replace(temp,path)
        finally:
            temp.unlink(missing_ok=True)


def state(output):
    folder,sidecar=locations(output)
    check(not any(p.is_symlink() for p in (output,folder,sidecar,folder/STAMP)),"OutputConflict","symbolic link at output")
    if not folder.exists():
        check(not output.exists() and not sidecar.exists(),"OutputConflict","unowned output "+str(output))
        return {}
    check(folder.is_dir() and (folder/STAMP).is_file(),"OutputConflict","unowned evidence directory")
    saved=parse(bounded(folder/STAMP))
    check(isinstance(saved,dict) and set(saved)=={"format","owner","files","artifactHash","manifestHash"}
          and saved["format"]=="AURA.W5.Owned/1" and saved["owner"]==output.name,"OutputConflict","owner marker")
    tracked=saved["files"]
    check(isinstance(tracked,dict) and all(NAME.fullmatch(n) for n in tracked),"OutputConflict","invalid receipt")
    for p,expected in [(output,saved["artifactHash"]),(sidecar,saved["manifestHash"]),
                       *((folder/n,v) for n,v in tracked.items())]:
        check(not p.is_symlink() and (not p.exists() or p.is_file() and sha(bounded(p))==expected),
              "OutputConflict","locally edited artifact "+str(p))
    return tracked


def publish(output,work,manifest,keep,emit):
    output=output.absolute()
    output.parent.mkdir(parents=True,exist_ok=True)
    folder,sidecar=locations(output)
    all_files=manifest["intermediates"]
    choose={"sources.json"}
    options={"asm":{n for n in all_files if n.endswith(".s")},"object":{n for n in all_files if n.endswith(".o")},
             **{kind:{"module."+kind} for kind in ("sir","oir","mir")}}
    for request in emit:
        check(request in options,"UnsupportedOutput",request)
        choose.update(options[request])
    if keep:
        choose=set(all_files)
    with locked(output.parent):
        previous=state(output)
        folder.mkdir(exist_ok=True)
        for name in choose:
            path=folder/name
            check(not path.is_symlink() and (name in previous or not path.exists()),"OutputConflict",str(path))
        manifest_raw=wire(manifest)
        receipt={"format":"AURA.W5.Owned/1","owner":output.name,"artifactHash":manifest["artifactHash"],
                 "manifestHash":sha(manifest_raw),"files":{n:all_files[n] for n in sorted(choose)}}
        for name in sorted(choose):
            atomic(folder/name,bounded(work/name))
        for name in previous.keys()-choose:
            (folder/name).unlink(missing_ok=True)
        atomic(sidecar,manifest_raw)
        atomic(output,bounded(work/"image"),0o755)
        atomic(folder/STAMP,wire(receipt))


def clean(folder):
    folder=Path(folder).absolute()
    check(not folder.is_symlink() and folder.is_dir(),"OutputConflict","expected W5 build directory")
    folders=[folder] if folder.name.endswith(".build") else sorted(p for p in folder.glob("*.build") if (p/STAMP).is_file())
    check(bool(folders),"NoBuild","no tracked W5 build directory")
    for candidate in folders:
        output=candidate.with_name(candidate.name[:-6])
        with locked(output.parent):
            tracked=state(output)
            for name in tracked:
                (candidate/name).unlink(missing_ok=True)
            output.unlink(missing_ok=True)
            locations(output)[1].unlink(missing_ok=True)
            (candidate/STAMP).unlink()
            if not any(candidate.iterdir()):
                candidate.rmdir()
    return {"status":"Accepted","cleaned":len(folders)}
