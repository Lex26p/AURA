"""Exercise Mod/1 delivery on the ordinary structured compiler and replay the linked ELF."""
from copy import deepcopy
import ctypes
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from allocation_package import canonical, write_archive
from r16_suite import EVIDENCE, ROOT, cli, load, run_words, sha

EXAMPLE=ROOT/"examples/libraries/system"
OUT=ROOT/"build/core1/r19/q7"


def refuse(code,*args):
    run=subprocess.run(["sh",ROOT/"aura",*args],capture_output=True,timeout=600)
    reply=json.loads(run.stdout)
    assert run.returncode==1 and not run.stderr and not reply["published"],(args,run,reply)
    assert reply["diagnostics"][0]["code"]==code,(args,reply)
    return reply["diagnostics"][0]


def run():
    OUT.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(prefix="aura-r19-modules-") as tmp:
        work=Path(tmp)
        store=work/"store"
        packages={}
        roots=[f"{n}@1.0.0" for n in ("systemAlpha","systemBeta","systemValues")]
        common=work/"values.lock"
        def release(label,descriptor,lock=None):
            path=work/(label+".aulib")
            args=["--lock",lock,"--store",store] if lock else []
            report=cli("package","build",descriptor,"--output",path,*args)
            assert cli("package","install",path,"--store",store)["package"]==report["package"]
            packages[label]={"pin":report["package"],"producer":report["validation"]["buildID"]}
        def lockfile(path,versions,update=False):
            return cli("package","lock",*[v for ver in versions for v in ("--root",ver)],"--store",store,
                       "--output",path,*(["--update"] if update else []))
        def client(path,lock,expected):
            args=["--lock",lock,"--package-store",store]
            result=cli("build",EXAMPLE/"client.cj1","--output",path,*args)
            verified=cli("verify",path,"--source",EXAMPLE/"client.cj1","--build-id",result["buildID"])
            observed=run_words(path,[10],3)
            assert observed["replies"]==[expected] and verified["artifactHash"]==sha(path)
            identity=load(Path(str(path)+".build")/"module-identity.json")
            plan=load(Path(str(path)+".build")/"semantic-plan.json")
            defs=identity["definitions"]
            calls={f["id"]:f["calls"] for f in plan["functions"]}
            names={q:rec["symbol"] for q,rec in defs.items()}
            for mid in ("alpha","beta"):
                reached=calls[names["function:"+mid+".create"]]
                assert set(reached)=={names["function:"+mid+"."+s] for s in ("step","init")}
                assert defs["function:"+mid+".step"]["public"] is False
            assert names["type:alpha.State"]!=names["type:beta.State"]
            value=names["type:values.Sample"]
            layouts=plan["types"][value]
            class Sample(ctypes.Structure):
                _fields_=[("tag",ctypes.c_uint8),("value",ctypes.c_uint64)]
            assert (layouts["size"],layouts["align"],layouts["offsets"])==(ctypes.sizeof(Sample),ctypes.alignment(Sample),
                        [Sample.tag.offset,Sample.value.offset])
            selected={f["id"]:f for f in plan["functions"]}
            assert all(selected[names["function:"+mid+".create"]]["result"]==value for mid in ("alpha","beta"))
            assert selected[names["function:values.pass"]]["params"][0][1]==value
            assert any(row[1]==[value] and row[2]==[names["function:values.pass"]] for row in plan["specializations"].values())
            assert not plan["types"][names["type:values.Batch"]]["copy"]
            return {"elf":sha(path),"buildID":result["buildID"],"verified":verified["root"],"lock":sha(lock),
                    "observed":observed,"expected":expected,"privateCalls":{mid:calls[names["function:"+mid+".create"]]
                                for mid in ("alpha","beta")},"typeID":defs["type:values.Sample"]["definitionID"],
                    "layout":{"size":layouts["size"],"align":layouts["align"],"offsets":layouts["offsets"]}}
        release("values",EXAMPLE/"values.json")
        lockfile(common,["systemValues@1.0.0"])
        release("alpha",EXAMPLE/"alpha.json",common)
        release("beta",EXAMPLE/"beta.json",common)
        lock=work/"client.lock"
        lockfile(lock,roots)
        r1=client(OUT/"old",lock,[11,12,11])
        source=load(EXAMPLE/"alpha.cj1")
        step=next(f for f in source["modules"][0]["functions"] if f["id"]=="step")
        assert step["body"]==[["return",["+","x",1]]]
        step["body"][0][1][2]=3
        (work/"alpha.cj1").write_bytes(canonical(source))
        descriptor=load(EXAMPLE/"alpha.json")
        (work/"alpha.json").write_bytes(canonical({**descriptor,"version":"1.1.0"}))
        release("alpha-v2",work/"alpha.json",common)
        assert packages["alpha"]["pin"]["publicID"]==packages["alpha-v2"]["pin"]["publicID"]
        assert packages["alpha"]["pin"]["contentHash"]!=packages["alpha-v2"]["pin"]["contentHash"]
        pinned=client(work/"rebuilt-old",lock,[11,12,11])
        assert pinned["elf"]==r1["elf"] and pinned["buildID"]==r1["buildID"]
        old_lock=lock.read_bytes()
        revised=[roots[0].replace("1.0.0","1.1.0"),*roots[1:]]
        deny=refuse("PackageUpdateRequired","package","lock",*[x for v in revised for x in ("--root",v)],
                    "--store",store,"--output",lock)
        assert lock.read_bytes()==old_lock
        lockfile(lock,revised,True)
        r2=client(OUT/"updated",lock,[13,12,13])
        assert r1["elf"]!=r2["elf"] and r1["typeID"]==r2["typeID"]
        negatives={"implicitUpgrade":deny}
        checkargs=["--lock",lock,"--package-store",store,"--output",OUT/"updated"]
        previous=sha(OUT/"updated")
        def failed_source(tag,doc,code):
            path=work/(tag+".cj1")
            path.write_bytes(canonical(doc))
            negatives[tag]=refuse(code,"build",path,*checkargs)
            assert sha(OUT/"updated")==previous
        base=load(EXAMPLE/"client.cj1")
        restricted=deepcopy(base)
        restricted["modules"][0]["functions"][0]["body"]=[["return",["call","alpha.step",10]]]
        failed_source("privateFunction",restricted,"PrivateDefinition")
        restricted=deepcopy(base)
        restricted["modules"][0]["functions"][0]["locals"].append(["hidden","beta.State"])
        failed_source("privateType",restricted,"PrivateDefinition")
        restricted=deepcopy(base)
        restricted["project"]["entry"]="alpha.step"
        failed_source("foreignEntry",restricted,"PackageEntryPoint")
        restricted=deepcopy(base)
        restricted["modules"][0]["functions"][0]["locals"].append(["incomplete"])
        failed_source("invalidBinding",restricted,"InvalidModuleDeclaration")
        restricted=deepcopy(base)
        restricted["modules"][0]["imports"].remove("beta")
        failed_source("missingImport",restricted,"UndeclaredModuleImport")
        # Change the public parameter type in a genuinely compiled later release.
        broken=next(f for f in source["modules"][0]["functions"] if f["id"]=="create")
        broken["params"][0][1]="U32"
        broken["body"][0][2][2]=["as","U64","x"]
        (work/"alpha.cj1").write_bytes(canonical(source))
        (work/"alpha.json").write_bytes(canonical({**descriptor,"version":"2.0.0"}))
        release("alpha-incompatible",work/"alpha.json",common)
        assert packages["alpha-incompatible"]["pin"]["publicID"]!=packages["alpha"]["pin"]["publicID"]
        copy=lock.read_bytes()
        bad=[roots[0].replace("1.0.0","2.0.0"),*roots[1:]]
        negatives["incompatible"]=refuse("PackagePublicIncompatible","package","lock",
                    *[x for v in bad for x in ("--root",v)],"--store",store,"--output",lock,"--update")
        assert lock.read_bytes()==copy
        # A valid artifact from a different release is presented at the old pin.
        swapped=store/"systemAlpha/1.1.0.aulib"
        original=swapped.read_bytes()
        try:
            swapped.write_bytes((work/"alpha-incompatible.aulib").read_bytes())
            negatives["replacement"]=refuse("PackageContentMismatch","build",EXAMPLE/"client.cj1",*checkargs)
            assert sha(OUT/"updated")==previous
        finally:
            swapped.write_bytes(original)
        old_after_updates=run_words(OUT/"old",[10],3)
        assert old_after_updates==r1["observed"]
        archive={"locks/old.lock":old_lock,"locks/updated.lock":lock.read_bytes()}
        for label in packages:
            archive["packages/"+label+".aulib"]=(work/(label+".aulib")).read_bytes()
        for version in ("old","updated"):
            path=OUT/version
            archive[version+"/program"]=path.read_bytes()
            archive[version+"/program.manifest.json"]=Path(str(path)+".manifest.json").read_bytes()
            for f in Path(str(path)+".build").iterdir():
                archive[version+"/program.build/"+f.name]=f.read_bytes()
        bundle=EVIDENCE/"r19-modules.zip"
        write_archive(bundle,archive)
        return {"format":"AURA.R19.SystemModuleQualification/1","status":"Accepted","Q7":{"source":"examples/libraries/system/client.cj1",
                "sourceHash":sha(EXAMPLE/"client.cj1"),"profile":base["project"]["requires"],"old":r1,"updated":r2,
                "oldRebuiltAfterInstall":pinned,"oldAfterUpgrade":old_after_updates},"packages":packages,
                "negative":negatives,"archive":sha(bundle),"test":sha(Path(__file__))}


if __name__=="__main__":
    result=run()
    (EVIDENCE/"r19-modules.json").write_bytes(canonical(result)+b"\n")
    print("Accepted structured Mod/1 packages, nominal ownership, private scopes and locked clients")
