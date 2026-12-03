"""Exercise an admitted capability migration and preserve a genuine R16 refusal."""
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from r17_suite import EVIDENCE, ROOT, Session, canonical, control, load, sha


def qualify(project_name,extension):
    source=ROOT/"examples"/project_name/"project.cj1"
    with TemporaryDirectory(prefix="aura-r17-capabilities-") as temp:
        work=Path(temp)
        session=Session(work,source)
        initial=session.call("Init",source=str(source))
        base=session.rev
        old_cache=load(session.directory/"cache.json")
        old_plan=load(session.directory/"plan.json")
        project=load(source)["project"]
        cap={"id":extension,"version":1}
        value={"requires":[*project["requires"],cap],"catalogs":{**project["catalogs"],extension:1}}
        changes=[{"op":"capabilities","target":initial["project"],"value":value}]
        with patch.dict(os.environ,{"AURA_MAX_PROJECT_BYTES":"16777216"}):
            stale=session.call("Validate",expected="ValidationFailed",changes=changes)
        assert stale["reason"]=="StaleCache" and session.rev==base,stale
        preview=session.call("Validate",changes=changes)
        stats=preview["analysis"]
        assert not preview["published"] and not stats["reused"]
        assert set(stats["invalidated"])==old_cache["entries"].keys()
        assert preview["diff"]["summary"]["capabilities"]==1
        receipt={"project":project_name,"capability":cap,"previousEnvironment":old_cache["environment"],
                 "invalidated":len(stats["invalidated"]),"removedSpecializations":stats["specializations"]["removed"],
                 "newSpecializations":stats["specializations"]["analyzed"],"staleHost":stale["reason"]}
        if project_name=="physical-memory":
            # R11 and R12 assign different identities to this same instantiation.
            assert set(stats["specializations"]["removed"])==set(old_plan["specializations"])!=set()
            assert stats["specializations"]["analyzed"] and not set(stats["specializations"]["analyzed"])&set(stats["removed"])
            rejected=session.call("Patch",expected="BuildFailed",changes=changes)
            old_image=sha(session.directory/"program")
            assert session.rev==base and old_image==initial["artifactHash"]
            # Rebuild the exact migration with the unmodified, cold R16 CLI.
            shutil.copytree(source.parent,work/"reference-source")
            entry=work/"reference-source/project.cj1"
            doc=load(entry)
            doc["project"].update(value)
            entry.write_bytes(canonical(doc))
            proc=subprocess.run(["sh",ROOT/"aura","build",entry,"--output",work/"reference"],
                                capture_output=True,timeout=600)
            full=json.loads(proc.stdout)
            assert proc.returncode==1 and not full["published"] and not (work/"reference").exists()
            cause=full["diagnostics"][0]
            worker=rejected["detail"]
            assert cause["code"]==worker["code"]=="StageObjectMismatch" and cause["detail"]==worker["detail"]
            return {**receipt,"oldImageIntact":old_image,"status":"Rejected","compiler":cause}
        checked=session.call("Patch",changes=changes,compareFull=True)
        assert stats==checked["analysis"] and checked["incremental"]["reference"]["identical"]
        new_plan=load(session.directory/"plan.json")
        new_cache=load(session.directory/"cache.json")
        assert "regionModel" not in old_plan and new_plan["regionModel"]==1
        assert new_cache["environment"]!=old_cache["environment"]
        assert set(stats["removed"])==old_cache["entries"].keys()-new_cache["entries"].keys()
        assert set(stats["specializations"]["removed"])==set(old_plan["specializations"])-set(new_plan["specializations"])
        delta=session.call("Diff",fromRevision=base,toRevision=session.rev,limit=1000)
        assert delta["summary"]["capabilities"]==1
        assert any(row=={"change":"capabilities","value":{"before":project["requires"],"after":value["requires"]}}
                   for row in delta["items"])
        session.call("Verify")
        observed=control("virtual",session.directory/"program",work,load(EVIDENCE/"r12-build-manifest.json"))
        return {**receipt,"status":"Accepted","environment":new_cache["environment"],"reusedDefinitions":stats["reused"],
                "elf":checked["artifactHash"],"full":checked["incremental"]["reference"],
                "objects":checked["incremental"]["objects"],"observation":observed}


if __name__=="__main__":
    with ProcessPoolExecutor(max_workers=2) as pool:
        virtual,physical=pool.map(qualify,("virtual-memory","physical-memory"),("memory-regions","data-model"))
    receipt={"format":"AURA.AI.CapabilityMigration/1","status":"Accepted","migration":virtual,
             "baselineLimitation":physical,"test":sha(Path(__file__))}
    (EVIDENCE/"r17-capabilities.json").write_bytes(canonical(receipt)+b"\n")
    print("Accepted VMM capability migration and original PMM rejection",flush=True)
