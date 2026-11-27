"""Verify a portable release against its source closure, approved compiler and real ELF."""
from pathlib import Path
import tempfile
from w1.wire import Failure
from w3.wire import Problem
from . import elf
from .driver import compile_into
from .inputs import restore
from .publish import NAME, locations
from .support import Fault, bounded, check, parse, sha, wire


def verify_build(path, *, expected_build_id=None, expected_revision=None):
    path=Path(path)
    suffix=".manifest.json"
    check(path.name.endswith(suffix),"InvalidManifest","expected <executable>.manifest.json")
    output=path.with_name(path.name[:-len(suffix)])
    folder,_=locations(output)
    try:
        raw=bounded(path)
        m=parse(raw)
        check(isinstance(m,dict) and raw==wire(m) and m.get("format")=="AURA.BuildManifest/1",
              "InvalidManifest","canonical W5 manifest")
        if expected_build_id is not None:
            check(expected_build_id==m["buildID"],"ProvenanceMismatch","externally pinned BuildID")
        if expected_revision is not None:
            check(expected_revision==m["revision"],"ProvenanceMismatch","externally pinned RevisionID")
        image=bounded(output)
        info=elf.inspect_image(image)
        check(sha(image)==m["artifactHash"],"ArtifactHashMismatch","ELF bytes and manifest")
        identity=info["symbols"].get("aura_build_"+m["buildID"][7:])
        check(identity and identity["address"]==info["entry"],"ProvenanceMismatch","build identity at _start")
        sources=bounded(folder/"sources.json")
        check(sha(sources)==m["sourceHash"],"ProvenanceMismatch","retained source closure")
        # Check each published optional output. With a slim export the source closure is sufficient.
        for name,digest in m["intermediates"].items():
            check(NAME.fullmatch(name),"InvalidManifest","unrecognised witness name")
            child=folder/name
            if child.exists():
                check(not child.is_symlink() and sha(bounded(child))==digest,"IntermediateMismatch",name)
        with tempfile.TemporaryDirectory(prefix="aura-verify-") as temp:
            base=Path(temp)
            src=restore(parse(sources),m["revision"],base)
            work=base/"independent"
            work.mkdir()
            order=m["objectOrder"]
            check(isinstance(order,list) and order and "start.o" in order,"InvalidManifest","object order")
            regenerated=compile_into(src,work,m["revision"],base,order[0]!="start.o",{})
            if m["tools"]!=regenerated["tools"] or m["implementation"]!=regenerated["implementation"]:
                raise Fault("ValidationEnvironment","exact recorded build toolchain required",status="Unknown")
            check(wire(m)==wire(regenerated),"ProvenanceMismatch","source-derived build manifest")
            check(bounded(work/"image")==image,"ArtifactHashMismatch","reproduced ELF differs")
        return {"status":"Accepted","buildID":m["buildID"],"revision":m["revision"],"artifactHash":m["artifactHash"],
                "recompiled":True,"linkedBytes":m["link"]["verifiedBytes"]}
    except (Failure,Problem) as exc:
        diagnostic=exc.report()
        code=diagnostic["diagnostic"]["code"]
        raise Fault(code,diagnostic["diagnostic"],stage="rebuild",
                    status="Unknown" if code=="ResourceLimit" else diagnostic["status"]) from exc
    except FileNotFoundError as exc:
        raise Fault("MissingEvidence",str(exc.filename),status="Unknown") from exc
    except elf.ElfFault as exc:
        raise Fault(exc.code,exc.detail,stage="ELF",status="Unknown" if exc.code=="ResourceLimit" else "Rejected") from exc
    except (KeyError,TypeError,ValueError,IndexError) as exc:
        raise Fault("InvalidManifest",str(exc)) from exc
