"""Q8: two local clients edit and run the grouped-record program through aura-ai."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from r17_suite import Session
from r19_numeric import OUT, EXAMPLES, EVIDENCE, U64_MAX, canonical, load, observe, sha


def main():
    with TemporaryDirectory(prefix="aura-r19-q8-") as tmp:
        work=Path(tmp)
        source=work/"project.cj1"
        shutil.copyfile(EXAMPLES/"group-u64.cj1",source)
        for module in load(source)["modules"]:
            shutil.copyfile(EXAMPLES/module["source"],work/module["source"])
        client=Session(work,source)
        initial=client.call("Init",source=str(source))
        second=Session(work,source)
        base=client.rev
        second.rev=base
        assert second.call("Inspect",revision=base)["project"]==initial["project"]
        parent=client.find("main","function")
        target=client.find("sumValues","function")
        uses=client.call("Query",relation="calls",id=target["id"],fields=["id","hash","definition"])
        assert uses["total"]==1
        call=uses["items"][0]
        assert client.call("Get",id=call["id"])["item"]["definition"]==parent["id"]
        # Keep the addressed call. Replace a separate occurrence in its supplier
        # to exercise retirement of an expression ID in the same atomic batch.
        old=next(row for row in client.ops(target) if row["name"]=="+")
        helper={"id":"combine","params":[["x","Value"],["y","Value"]],"result":"Value","locals":[],
                "body":[["return",["record","Value",["+",["+", "x.n","y.n"],1]]]]}
        changes=[{"op":"add","kind":"module","target":initial["project"],"as":"module",
                  "value":{"id":"adjustment","types":[],"functions":[]}},
                 {"op":"add","kind":"function","target":"$module","as":"helper","value":helper},
                 {"op":"visibility","target":"$helper","value":"public"},
                 {"op":"argument","target":call["id"],"index":0,"value":"combine","expect":{"hash":call["hash"]}},
                 {"op":"replace","target":old["id"],"value":["+","y.n","x.n"]}]
        before=client.directory
        old_source=sha(before/"source/project.cj1")
        old_elf=sha(before/"program")
        preview=client.call("Validate",changes=changes)
        assert not preview["published"] and client.directory==before
        new=client.call("Patch",changes=changes,compareFull=True,reason="Apply a handling unit to each received record")
        # The second process keeps its original base, but observes the winner's current pointer.
        second.rev=client.rev
        conflict=second.call("Patch",baseRevision=base,changes=changes,expected="RevisionConflict")
        retired=client.call("Get",expected="StaleID",id=old["id"])
        current=client.call("Get",id=call["id"])["item"]
        assert current["operands"][0]=="combine" and current["definition"]==parent["id"]
        assert client.find("combine","function")["public"]
        delta=client.call("Diff",fromRevision=base,toRevision=client.rev,limit=1000)
        assert delta["summary"]["semantic"]>0 and delta["summary"]["edges"]>0
        history=client.call("History")
        assert [r["revision"] for r in history["items"]]==[client.rev,base]
        build=client.call("Build",compareFull=True)
        verified=client.call("Verify")
        assert new["incremental"]["reference"]["identical"] and build["incremental"]["reference"]["identical"]
        assert build["artifactHash"]==sha(client.directory/"program")==verified["artifactHash"]
        failed=client.call("Patch",expected="ValidationFailed",changes=[
            {"op":"argument","target":call["id"],"index":2,"value":True}])
        assert sha(before/"program")==old_elf and sha(before/"source/project.cj1")==old_source
        words=[3,U64_MAX,2,5,1,7,2,3]
        observations={"original":observe(before/"program",words,[0,2,1,7,2,8]),
                      "edited":observe(client.directory/"program",words,[0,2,1,8,2,10])}
        # Materialize a portable product; revision bundles use workspace-local links.
        product=OUT/"q8"
        product.mkdir(parents=True,exist_ok=True)
        for leaf in ("program","program.manifest.json"):
            shutil.copy2(client.directory/leaf,product/leaf)
        for leaf in ("program.build","source"):
            shutil.copytree(client.directory/leaf,product/leaf,dirs_exist_ok=True)
        result={"status":"Accepted","test":sha(Path(__file__)),"original":"examples/flow/group-u64.cj1",
                "source":"q8/source/project.cj1","sourceHash":sha(product/"source/project.cj1"),
                "profile":load(source)["project"]["requires"],"elf":verified["artifactHash"],"buildID":verified["buildID"],
                "base":base,"revision":client.rev,"call":call["id"],"retired":retired,"conflict":conflict,
                "refused":failed,"requests":client.events+second.events,"changes":changes,"diff":delta["summary"],
                "history":history["items"],"incremental":new["incremental"],"analysis":new["analysis"],
                "observations":observations}
        (EVIDENCE/"r19-ai.json").write_bytes(canonical(result)+b"\n")
        print("Accepted Q8: atomic edit, conflict, retired occurrence, both ELF observations")


if __name__=="__main__":
    main()
