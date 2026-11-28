"""Submit the complete compiler boundary graph to the selected native compiler.

Provider bodies are compiled in their own compilation units. Here only their
published contracts and type layouts participate in cross-project resolution.
"""
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from native.stage2 import profile
from native.stage2.identity import compiler_release
from w1.wire import cj1
from w2.tests import programs as core
from w5.inputs import restore
from w5.publish import atomic
from w5.support import bounded, check, parse, sha, wire


def contract_package(source):
    module, = source["modules"]
    project = source["project"]
    view = cj1.public_view(module,"api",project["id"])
    needed = {e["target"] for e in module["exports"]} | {project["entry"]["def"]}
    needed.update(f["key"]["def"] for f in view["typeFacts"] if "layout" in f)
    definitions = []
    for d in module["definitions"]:
        if d["id"] not in needed:
            continue
        if d["kind"] == "function":
            contract = d["body"]["contract"]
            result = contract["result"]
            check(result in ("U8","U32"),"UnsupportedProfile","compiler interface result")
            body = core.block("entry",[],core.ret({result.lower():0}))
            d = {**d,"body":{"entry":"entry","contract":contract,"blocks":[body]}}
        definitions.append(d)
    public = {**module,"definitions":definitions}
    check(cj1.public_view(public,"api",project["id"]) == view,
          "SnapshotMismatch","compiler interface projection")
    return cj1.package(project,[public],change="stage2-contracts",parents=[source["revisionID"]])


def project_boundary(root, providers):
    projected = {k:(v if k=="integer" else contract_package(v)) for k,v in providers.items()}
    revisions = {providers[k]["revisionID"]:p["revisionID"] for k,p in projected.items()}
    module, = root["modules"]
    probe = core.linear("admit",[],"U8",[],core.ret({"u8":0}))
    module = {**module,"definitions":[*module["definitions"],probe]}
    project = {**root["project"],"entry":{"module":module["id"],"def":"admit"}}
    primary = cj1.package(project,[module],change="stage2-contracts",parents=[root["revisionID"]])
    primary["snapshot"]["locks"] = [{**edge,"revision":revisions[edge["revision"]]}
                                    for edge in root["snapshot"]["locks"]]
    primary["revision"]["root"] = cj1.digest("root",primary["snapshot"])
    primary["revisionID"] = cj1.digest("revision",primary["revision"])
    return primary, projected


def admit(executable, evidence):
    producer = compiler_release(executable)
    _,root,providers = profile.load()
    check(producer["generation"]==1 and producer["revision"]==root["revisionID"],
          "ProvenanceMismatch","native producer of compiler graph validation")
    primary, projected = project_boundary(root,providers)
    packages = list(projected.values())+[primary]
    with TemporaryDirectory(prefix="aura-mod1-") as tmp:
        store = Path(tmp)
        source = restore(packages,primary["revisionID"],store)
        elf = store/"graph-probe"
        command = [executable,"build",source,"--store",store,"--revision",primary["revisionID"],
                   "--output",elf]
        completed = subprocess.run(command,capture_output=True,timeout=900)
        result = parse(completed.stdout)
        check(completed.returncode==0 and result["status"]=="Accepted","NativeMod1",result)
        check(result["compiler"]==producer and result["reused"]==[] and
              result["adapterAudit"]["pythonProducerCalls"]==result["adapterAudit"]["nativeLibraryLoads"]==0,
              "ProvenanceMismatch","cold native validation of compiler graph")
        manifest = parse(bounded(store/"graph-probe.manifest.json"))
        closure = parse(bounded(store/"graph-probe.build"/"sources.json"))
        check({p["revisionID"]:cj1.encode(p) for p in closure} ==
              {p["revisionID"]:cj1.encode(p) for p in packages},"SnapshotMismatch","native admitted closure")
        ran = subprocess.run([elf],capture_output=True,timeout=10)
        check((ran.returncode,ran.stdout,ran.stderr)==(0,b"",b""),"NativeMod1","graph probe execution")
    row = {"format":"AURA.NativeCompilerMod1/1","status":"Accepted","producer":producer,
           "revision":root["revisionID"],"root":root["revision"]["root"],
           "rootImports":root["modules"][0]["imports"],"lockedBindings":root["snapshot"]["locks"],
           "projects":{name:{"original":p["revisionID"],"admitted":projected[name]["revisionID"]}
                       for name,p in providers.items()},
           "admittedRootRevision":primary["revisionID"],"admittedRoot":primary["revision"]["root"],
           "nativeStages":result["stages"],"probeBuildID":manifest["buildID"],
           "probeValidationID":manifest["validationID"],"probeELF":manifest["artifactHash"]}
    row["validationID"] = sha(wire(row))
    atomic(evidence,wire(row))
    print(row["validationID"],len(row["lockedBindings"]),"native Mod/1 bindings")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",type=Path,required=True)
    parser.add_argument("--evidence",type=Path,default=Path("evidence/bootstrap/w8.10/native-mod1.json"))
    args = parser.parse_args()
    admit(args.compiler.resolve(),args.evidence)
