"""Materialize ordinary CJ1 revisions and atomically select the accepted revision."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import tempfile

import cli
from ai_common import identity, require
from core1_profile import read_project_with_size
from publication import canonical, file_hash, locked
from structured_build import resolve


def write(path,data):
    path.write_bytes(canonical(data))


def load(path):
    return json.loads(path.read_bytes())


def read_sources(path):
    project_pin=file_hash(path)
    document,profile,size=read_project_with_size(path)
    require(profile=="Core1" and {"id":"structured-places","version":1} in document["project"]["requires"],
            "InvalidRequest","structured editing requires structured-places/1")
    model,module_pins=resolve(document,path.resolve().parent,size)
    require(file_hash(path)==project_pin,"RevisionConflict","project changed during reading")
    return document,model,{"project":project_pin,**module_pins}


def same_sources(path,pins):
    try:
        _,_,actual=read_sources(path)
    except (OSError,ValueError,cli.Diagnostic) as exc:
        require(False,"RevisionConflict","source no longer resolves",source=str(path),actual=str(exc))
    require(actual==pins,"RevisionConflict","source files changed",expected=pins,actual=actual)


def json_file_name(name):
    require(isinstance(name,str) and name not in ("",".","..") and Path(name).name==name,
            "VerificationFailed","invalid revision file",actual=name)
    return name


def snapshot(path,folder):
    doc,model,pins=read_sources(path)
    folder.mkdir()
    entry=folder/json_file_name(path.name)
    entry.write_bytes(path.read_bytes())
    for row in doc["modules"]:
        if "source" in row:
            name=row["source"]
            (folder/name).write_bytes((path.resolve().parent/name).read_bytes())
    _,captured,captured_pins=read_sources(entry)
    require(captured==model and captured_pins==pins,"RevisionConflict","import changed during snapshot")
    same_sources(path,pins)
    return entry,model,pins


def module_nodes(index):
    return {n["path"][1]:k for k,n in index["nodes"].items()
            if n["kind"]=="module" and n["path"][:1]==["modules"]}


def materialize(old,model,anchors,folder):
    original=old.source
    document=load(original)
    prior=module_nodes(old.index)
    rows={prior[i]:r for i,r in enumerate(document["modules"])}
    prior_modules={prior[i]:m for i,m in enumerate(old.model["modules"])}
    files={row["source"] for row in rows.values() if "source" in row}
    files.add(original.name)
    folder.mkdir()
    new_rows=[]
    for i,module in enumerate(model["modules"]):
        mid=anchors.get(("modules",i))
        previous=rows.get(mid)
        if previous is not None and "example" in previous:
            require(module==prior_modules[mid],"DependencyConflict","owner-pinned shared module",element=mid)
            new_rows.append(previous)
        elif previous is not None and "source" not in previous:
            new_rows.append(module)
        else:
            name=previous["source"] if previous else "module-"+identity("filename",mid or module["id"])[7:31]+".cj1"
            if not previous:
                require(name not in files,"InvalidPatch","module file collision")
                files.add(name)
            data=(original.parent/name).read_bytes() if previous and module==prior_modules[mid] else canonical(module)
            (folder/name).write_bytes(data)
            new_rows.append({"source":name})
    require(all(mid in anchors.values() for mid,r in rows.items() if "example" in r),
            "DependencyConflict","cannot remove a pinned import through its consumer")
    entry=folder/original.name
    current={**model,"modules":new_rows}
    entry.write_bytes(original.read_bytes() if current==document else canonical(current))
    _,actual,pins=read_sources(entry)
    require(actual==model,"ValidationFailed","materialized CJ1 differs from candidate")
    return entry,pins


def open_workspace(path,init):
    path=path.absolute()
    if init:
        path.mkdir(parents=True,exist_ok=True)
    require(path.is_dir(),"InvalidRequest","workspace does not exist")
    marker=path/".aura-structural-v1"
    with locked(path):
        if init and not marker.exists():
            require(not any(path.iterdir()),"InvalidRequest","initialization requires an empty workspace")
            marker.touch()
            (path/"revisions").mkdir()
        require(marker.is_file() and (path/"revisions").is_dir(),"InvalidRequest","unknown workspace format")
    return path


def head(store):
    pointer=store/"current"
    if not pointer.is_symlink():
        require(not pointer.exists(),"VerificationFailed","invalid current pointer")
        return None
    target=os.readlink(pointer)
    require(re.fullmatch(r"revisions/[a-f0-9]{64}",target),"VerificationFailed","invalid revision pointer")
    return "sha256:"+target.split("/")[1]


def record_at(store,rid):
    require(isinstance(rid,str) and re.fullmatch(r"sha256:[a-f0-9]{64}",rid),
            "StaleID","invalid revision identity",actual=rid)
    directory=store/"revisions"/rid[7:]
    require(directory.is_dir(),"StaleID","unknown revision",actual=rid)
    receipt=load(directory/"revision.json")
    require(identity("revision",receipt)==rid,"VerificationFailed","revision identity mismatch",actual=rid)
    return directory,receipt


class Revision:
    def __init__(self,store,rid):
        self.id=rid
        self.directory,self.receipt=record_at(store,rid)
        self.source=self.directory/"source"/json_file_name(self.receipt["entryFile"])
        self.program=self.directory/"program"
        self._loaded={}

    def item(self,name):
        if name not in self._loaded:
            path=self.directory/(name+".json")
            expected=self.receipt["files"][name]
            code="StaleCache" if name=="cache" else "StaleSemanticPlan" if name=="plan" else "VerificationFailed"
            self._loaded[name]=checked_json(path,expected,code)
        return self._loaded[name]

    @property
    def index(self):
        return self.item("index")

    @property
    def model(self):
        if "model" not in self._loaded:
            _,model,pins=read_sources(self.source)
            require(pins==self.receipt["sources"],"RevisionConflict","accepted CJ1 was changed")
            self._loaded["model"]=model
        return self._loaded["model"]

    def check_inputs(self):
        same_sources(Path(self.receipt["origin"]),self.receipt["originPins"])
        same_sources(self.source,self.receipt["sources"])


def checked_json(path,expected,code):
    from publication import digest
    try:
        raw=path.read_bytes()
    except OSError as exc:
        require(False,code,"revision file unavailable",file=path.name,expected=expected,actual=str(exc))
    actual=digest(raw)
    require(actual==expected,code,path.name,expected=expected,actual=actual)
    return json.loads(raw)


@contextmanager
def staging(store):
    with tempfile.TemporaryDirectory(prefix=".transaction-",dir=store) as temp:
        path=Path(temp)/"bundle"
        path.mkdir()
        yield path


def check_provider(bundle,receipt):
    """Recheck the two owner inputs of the independently verified R16 build."""
    from consistency_gate import DOMAIN
    from publication import digest
    manifest=load(bundle/"program.manifest.json")
    build_id=manifest.pop("buildID")
    require(build_id==receipt["buildID"]==digest(DOMAIN+canonical(manifest)),
            "VerificationFailed","provider build identity")
    graph=checked_json(bundle/"program.build/provenance.json",manifest["intermediates"]["provenance.json"],
                       "VerificationFailed")
    pins=graph["environment"]["external"]
    declaration=Path(receipt["provider"])
    owner=declaration.parent.resolve()
    require(declaration.resolve().parent==owner,"RevisionConflict","provider declaration outside owner directory")
    doc=checked_json(declaration,pins["declaration"],"RevisionConflict")
    obj=(owner/json_file_name(doc["object"])).resolve()
    require(obj.parent==owner,"RevisionConflict","provider object outside owner directory")
    try:
        actual=file_hash(obj)
    except OSError:
        actual="unavailable"
    require(actual==pins["provider"],"RevisionConflict","provider object changed",
            expected=pins["provider"],actual=actual)


def publish(store,bundle,receipt,previous):
    rid=identity("revision",receipt)
    write(bundle/"revision.json",receipt)
    with locked(store):
        actual=head(store)
        require(actual==previous,"RevisionConflict","another transaction committed",expected=previous,actual=actual)
        if previous:
            Revision(store,previous).check_inputs()
        same_sources(Path(receipt["origin"]),receipt["originPins"])
        same_sources(bundle/"source"/receipt["entryFile"],receipt["sources"])
        if receipt["provider"]:
            check_provider(bundle,receipt)
        final=store/"revisions"/rid[7:]
        if final.exists():
            _,prior=record_at(store,rid)
            require(prior==receipt,"VerificationFailed","existing revision differs")
            for k,pin in receipt["files"].items():
                require(file_hash(final/(k+".json"))==pin,"VerificationFailed",k)
            same_sources(final/"source"/receipt["entryFile"],receipt["sources"])
            require(file_hash(final/"program")==receipt["artifactHash"],"VerificationFailed","stored ELF differs")
        else:
            os.rename(bundle,final)
        next_pointer=bundle.parent/"next"
        next_pointer.symlink_to("revisions/"+rid[7:])
        os.replace(next_pointer,store/"current")
    return rid
