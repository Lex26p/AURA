"""Check owner-supplied SysV declaration and ET_REL at both R17 admission boundaries."""
from contextlib import contextmanager
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from o6_controls import BASE, EVIDENCE, ROOT, Session, canonical, file_change, load, sha


def qualify(work):
    package=EVIDENCE/"r19-abi.zip"
    historical=load(EVIDENCE/"r19-abi.json")
    assert sha(package)==historical["archive"]
    with ZipFile(package) as archive:
        for name in ("source.cj1","provider.json","provider.o"):
            (work/name).write_bytes(archive.read("q5/"+name))
    source=work/"source.cj1"
    declaration=work/"provider.json"
    obj=work/"provider.o"
    assert sha(source)==historical["Q5"]["sourceHash"]
    assert sha(obj)==historical["Q5"]["foreignObject"] and sha(declaration)==historical["Q5"]["provider"]
    s=Session(work,source)
    initial=s.call("Init",source=str(source),provider=str(declaration))
    assert initial["artifactHash"]==historical["Q5"]["elf"]
    base=s.rev
    before=s.directory
    target=s.find("taggedStep","function")
    request={"baseRevision":base,"changes":[{"op":"visibility","target":target["id"],"value":"public"}]}
    assert not s.call("Validate",**request)["published"]
    oldpins=load(before/"program.build/provenance.json")["environment"]["external"]
    assert oldpins=={"declaration":sha(declaration),"provider":sha(obj)}

    # The R16 reuse check must reject a changed owner ET_REL before creating
    # the new native result, even after a successful semantic Validate.
    with file_change(obj,obj.read_bytes()+b" "):
        rejected=s.call("Patch",expected="BuildFailed",**request)
        assert rejected["detail"]["code"]=="RuntimeIdentity",rejected
    print("Verified owner object identity before native reuse",flush=True)

    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import ai_cli
    import ai_workspace
    from ai_common import Fault
    real_publish=ai_workspace.publish
    real_lock=ai_workspace.locked
    checked={}
    def check_at_publication(store,bundle,receipt,previous):
        # Exercise the actual lock-protected publication boundary on a fully
        # verified private bundle. No background races or timing assumptions.
        for kind,part in (("declaration",declaration),("provider",obj)):
            @contextmanager
            def owner_change(directory):
                assert directory==store
                with real_lock(directory),file_change(part,part.read_bytes()+b" "):
                    yield
            try:
                with patch.object(ai_workspace,"locked",owner_change):
                    real_publish(store,bundle,receipt,previous)
            except Fault as exc:
                assert exc.code=="RevisionConflict" and exc.context["expected"]==oldpins[kind],exc.context
                assert exc.context["expected"]!=exc.context["actual"] and ai_workspace.head(store)==base
                assert len(list((store/"revisions").iterdir()))==1
                checked[kind]={"code":exc.code,"expected":oldpins[kind],"actual":exc.context["actual"]}
            else:
                raise AssertionError("owner pins must be checked while publishing")
        return real_publish(store,bundle,receipt,previous)
    with patch.object(ai_cli,"publish",check_at_publication):
        s.rev,admitted=ai_cli.dispatch(s.store,request,"patch")
    assert checked.keys()==oldpins.keys() and admitted["published"] and s.rev!=base
    verified=s.call("Verify")
    assert verified["artifactHash"]==initial["artifactHash"]
    run=subprocess.run([s.directory/"program"],input=struct.pack("<Q",0),capture_output=True,timeout=15,check=True)
    assert run.stdout==struct.pack("<3Q",10,47,1) and not run.stderr
    return {"archive":sha(package),"baseBuildID":initial["buildID"],"validatedBeforeMutation":True,
            "beforeBuild":{"code":rejected["code"],"compiler":rejected["detail"]["code"]},
            "atPublication":checked,"restored":{"buildID":verified["buildID"],"elf":verified["artifactHash"],
                                                "words":[10,47,1]}}


if __name__=="__main__":
    with TemporaryDirectory(prefix="aura-o6-provider-") as tmp:
        checked=qualify(Path(tmp))
    output=ROOT/"evidence/optimization/o6-provider.json"
    output.write_bytes(canonical({"format":"AURA.O6.Provider/1","base":BASE,"test":sha(Path(__file__)),
                                  "status":"Accepted","evidence":checked})+b"\n")
    print("Accepted current owner declaration and object under the R17 publication lock")
