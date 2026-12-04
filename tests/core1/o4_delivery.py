"""Pin the starting runtime and audit the O4 product archive on Linux x86-64."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, check_build_id, digest, write_archive
from concurrency_package import CC_FLAGS, LINK_FLAGS, PROGRAM_DOMAIN, compile_object
from allocation_link import CC_FLAGS as R5_FLAGS
from r19_delivery import checksums


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/"build/core1/o4"
EVIDENCE = ROOT/"evidence/optimization"
BASE = "c82f9280da5d53a07df015d9520f0303a8095f47"
RUNTIME_FILES = ("allocation.c","allocation.h","concurrency.c","concurrency.h")
VARIANTS = ("base","candidate")
ARCHIVE = EVIDENCE/"o4-products.zip"
INDEX = EVIDENCE/"o4-build-manifest.json"
CONTROLS = ("o4-clients.json","o4-contracts.json","o4-measurements.json")


def git(*args):
    return subprocess.check_output(["git",*args],cwd=ROOT)


def read_json(path):
    return json.loads(path.read_bytes())


def historical_inputs():
    r19 = ROOT/"evidence/core1/r19-build-manifest.json"
    indices = (r19,EVIDENCE/"o2-build-manifest.json",EVIDENCE/"o3-build-manifest.json")
    pins = {}
    for index in indices:
        rel = index.relative_to(ROOT).as_posix()
        assert index.read_bytes()==git("show",BASE+":"+rel),rel
        pins[rel] = digest(index.read_bytes())
    archives = read_json(r19)["archives"]
    for name,pin in archives.items():
        assert digest((r19.parent/name).read_bytes())==pin,name
    return {"commit":BASE,"runtimeSources":{name:digest(git("show",BASE+":runtime/"+name)) for name in RUNTIME_FILES},
            "manifests":pins,"r19Archives":archives}


def preflight():
    assert git("rev-parse","HEAD").decode().strip()==BASE
    assert git("branch","--show-current").decode().strip()=="master"
    pins = historical_inputs()
    assert all(digest((ROOT/"runtime"/name).read_bytes())==pin for name,pin in pins["runtimeSources"].items())
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/"baseline.json").write_bytes(canonical(pins)+b"\n")
    print("Pinned O3 runtime sources and the twelve R19 archives")


def runtime_objects(variant):
    directory = OUT/variant/"runtime"
    directory.mkdir(parents=True,exist_ok=True)
    source = ROOT/"runtime"
    files = {name:digest((source/name).read_bytes()) for name in RUNTIME_FILES}
    if variant=="base":
        assert files==read_json(OUT/"baseline.json")["runtimeSources"]
    cc = Path(shutil.which("cc")).resolve(strict=True)
    hosted, standalone = directory/"concurrency.o", directory/"allocation.o"
    compile_object(source/"concurrency.c",hosted)
    subprocess.run([cc,*R5_FLAGS,source/"allocation.c","-o",standalone],check=True)
    objects = {}
    for obj in (hosted,standalone):
        names = subprocess.check_output(["nm","--extern-only","--defined-only","--format=posix",obj],text=True)
        objects[obj.name] = {"hash":digest(obj.read_bytes()),"exports":sorted(row.split()[0] for row in names.splitlines())}
    settings = ("WORKERS","WORKER_LIMIT","GROUPS","TASKS","PORTS","CELLS","CHANNEL_CAPACITY")
    host = {"system":platform.system(),"release":platform.release(),"machine":platform.machine()}
    record = {"sources":files,"objects":objects,"host":host,"cpuAffinity":sorted(os.sched_getaffinity(0)),
              "cc":{"version":subprocess.check_output([cc,"--version"],text=True).splitlines()[0],"hash":digest(cc.read_bytes())},
              "environment":{k:os.environ.get("AURA_"+k) for k in settings},
              "hostedCompileFlags":CC_FLAGS,"hostedLinkFlags":LINK_FLAGS,"standaloneFlags":R5_FLAGS}
    (directory/"build.json").write_bytes(canonical(record)+b"\n")
    print(variant,objects["concurrency.o"]["hash"])


def check_o3():
    from r16_suite import cli
    from r19_numeric import observe, U64_MAX
    accepted = read_json(EVIDENCE/"o3-build-manifest.json")["products"]["candidate/q1"]
    source = ROOT/"examples/flow/group-u64.cj1"
    with TemporaryDirectory(prefix="aura-o4-q1-") as tmp:
        image = Path(tmp)/"program"
        build = cli("build",source,"--output",image)
        verified = cli("verify",image,"--source",source,"--build-id",build["buildID"])
        machine = read_json(Path(str(image)+".build/native-machine.json"))["functions"]["encode"]
        assert verified["artifactHash"]==digest(image.read_bytes())==accepted["elf"]
        assert machine==accepted["machine"]
        run = observe(image,[3,U64_MAX,2,5,1,7,2,3],[0,2,1,7,2,8])
    (OUT/"o3-control.json").write_bytes(canonical({"verify":verified,"encode":machine,"run":run})+b"\n")
    print("Accepted Q1/U64 ELF, direct return and linked program output")


def package():
    files = {"baseline.json":(OUT/"baseline.json").read_bytes(),"o3-control.json":(OUT/"o3-control.json").read_bytes()}
    for variant in VARIANTS:
        root = OUT/variant
        build = read_json(root/"runtime/build.json")
        build["host"] = {k:build["host"][k] for k in ("system","release","machine")}
        files[f"{variant}/runtime/build.json"] = canonical(build)+b"\n"
        for item in ("allocation.o","concurrency.o"):
            files[f"{variant}/runtime/{item}"] = (root/"runtime"/item).read_bytes()
        program = root/"guarded-read"
        for item in ("program","program.manifest.json"):
            files[f"{variant}/{item}"] = (program/item).read_bytes()
        for item in read_json(program/"program.manifest.json")["intermediates"]:
            files[f"{variant}/program.build/{item}"] = (program/"program.build"/item).read_bytes()
    files["source/guarded-read.cj1"] = (ROOT/"examples/concurrency/guarded-read.cj1").read_bytes()
    write_archive(ARCHIVE,files)


def check_counts(measurements,variant):
    for case,(size,pos,workers,stale) in measurements["cases"].items():
        row = measurements["initial"][variant][case]["observed"]
        count = measurements["observedOperations"]
        scans = count*(2 if variant=="base" and not stale else 1)
        # These three densities use the reserved 512 rows and at most one full page.
        assert size in (8,64,576)
        span = max(size,512) if stale else pos+1
        assert row["errors"]==row["wrongSearchID"]==0
        assert row["completed"]==row["lockCount"]==count and row["peakWorkers"]==workers
        assert (row["searches"],row["visited"],row["found"])==(scans,scans*span,0 if stale else scans),case
        for pair in measurements["pairs"][case]:
            both = pair["samples"]
            assert both["base"]["checksum"]==both["candidate"]["checksum"]
            assert both[variant]["completed"]==measurements["plainOperations"] and both[variant]["errors"]==0


def audit(release):
    clients,contracts,measurements = (read_json(EVIDENCE/f) for f in CONTROLS)
    assert clients["status"]==contracts["status"]=="Accepted" and contracts["observationsIdentical"]
    history = historical_inputs()
    assert measurements["baseline"]==contracts["baseRevision"]==BASE
    assert set(git("diff","--name-only",BASE,release,"--","runtime").decode().splitlines())=={
        "runtime/concurrency.c","runtime/allocation.c"}
    bench = ROOT/"research/optimization/o4"
    assert measurements["observer"]==digest((bench/"bench.py").read_bytes())
    expected_q1 = read_json(EVIDENCE/"o3-build-manifest.json")["products"]["candidate/q1"]
    products = {}
    with ZipFile(ARCHIVE) as z:
        checksums(z)
        assert json.loads(z.read("baseline.json"))==history
        q1 = json.loads(z.read("o3-control.json"))
        assert q1["verify"]["artifactHash"]==expected_q1["elf"] and q1["encode"]==expected_q1["machine"]
        assert q1["run"]["actual"]==[0,2,1,7,2,8]
        source = z.read("source/guarded-read.cj1")
        assert source==(ROOT/"examples/concurrency/guarded-read.cj1").read_bytes()
        for variant in VARIANTS:
            key = variant+"/"
            revision = BASE if variant=="base" else release
            rt = json.loads(z.read(key+"runtime/build.json"))
            runtime = {name:digest(git("show",revision+":runtime/"+name)) for name in RUNTIME_FILES}
            assert runtime==rt["sources"]==measurements["builds"][variant]["runtime"]
            assert {"runtime/"+n:h for n,h in runtime.items()}==contracts[variant]["runtime"]
            for obj,info in rt["objects"].items():
                data = z.read(key+"runtime/"+obj)
                assert digest(data)==info["hash"]
                with TemporaryDirectory() as temp:
                    path = Path(temp)/obj
                    path.write_bytes(data)
                    symbols = subprocess.check_output(["nm","--extern-only","--defined-only","--format=posix",path],text=True)
                    assert info["exports"]==sorted(row.split()[0] for row in symbols.splitlines())
            image = z.read(key+"program")
            manifest = json.loads(z.read(key+"program.manifest.json"))
            check_build_id(manifest,PROGRAM_DOMAIN)
            assert manifest["sourceHash"]==digest(canonical(json.loads(source)))
            for leaf,pin in manifest["intermediates"].items():
                assert digest(z.read(key+"program.build/"+leaf))==pin
            link = json.loads(z.read(key+"program.build/runtime-link.json"))
            assert manifest["allocation"]["runtimeLink"]==link and link["sources"]==runtime
            assert link["ccFlags"]==rt["hostedCompileFlags"] and link["ldFlags"]==rt["hostedLinkFlags"]
            assert rt["cc"]==link["tools"]["cc"]
            measured = measurements["builds"][variant]
            assert measured["benchSource"]==digest((bench/"read_bench.c").read_bytes())
            assert measured["probeHeader"]==digest((bench/"probe.h").read_bytes())
            assert measured["ccFlags"]==rt["hostedCompileFlags"] and measured["linkFlags"]==rt["hostedLinkFlags"]
            plain = measured["products"]["plain"]
            assert plain["runtimeObject"]==rt["objects"]["concurrency.o"]["hash"]==link["runtimeObject"]
            diag = clients[variant]["guarded-read"]
            assert digest(image)==manifest["artifactHash"]==link["artifactHash"]==diag["elf"]
            assert diag["buildID"]==manifest["buildID"] and diag["sourceBytes"]==digest(source)
            assert diag["debugger"]["totalSearches"]==(14 if variant=="base" else 7)
            assert diag["debugger"]["gdbScriptHash"]==digest((ROOT/"tests/core1/o4_guarded_read.gdb").read_bytes())
            with TemporaryDirectory(prefix="aura-o4-audit-") as temp:
                binary = Path(temp)/"program"
                binary.write_bytes(image)
                binary.chmod(0o700)
                for observation in diag["runs"]:
                    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
                    proc = subprocess.run([binary],capture_output=True,env={**env,"AURA_WORKERS":str(observation["workers"])},
                                          timeout=20)
                    assert proc.returncode==observation["exit"]==7 and not proc.stdout and not proc.stderr
            check_counts(measurements,variant)
            products[variant] = {"revision":revision,"runtimeSources":runtime,"runtimeObjects":rt["objects"],
                                 "elf":diag["elf"],"buildID":diag["buildID"],"link":manifest["intermediates"]["runtime-link.json"]}
    for obj in ("allocation.o","concurrency.o"):
        assert products["base"]["runtimeObjects"][obj]["exports"]==products["candidate"]["runtimeObjects"][obj]["exports"]
    for case in clients["base"]:
        before,after = (clients[v][case] for v in VARIANTS)
        assert before["runs"]==after["runs"] and before["sourceBytes"]==after["sourceBytes"]
        for variant,row in zip(VARIANTS,(before,after)):
            obj = "allocation.o" if case=="buffer" else "concurrency.o"
            assert row["runtimeObject"]==products[variant]["runtimeObjects"][obj]["hash"]
    harness = sorted((ROOT/"tests/core1").glob("o4_*.*"))+sorted((ROOT/"research/optimization/o4").glob("*"))
    return {"format":"AURA.O4.Delivery/1","baseline":BASE,"release":release,"historical":history,
            "archive":{"name":ARCHIVE.name,"hash":digest(ARCHIVE.read_bytes())},"products":products,
            "controls":{n:digest((EVIDENCE/n).read_bytes()) for n in CONTROLS},
            "harness":{p.relative_to(ROOT).as_posix():digest(p.read_bytes()) for p in harness if p.is_file()},
            "q1Control":q1["verify"]["artifactHash"]}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group()
    mode.add_argument("--baseline",action="store_true")
    mode.add_argument("--objects",choices=("base","candidate"))
    mode.add_argument("--check-o3",action="store_true")
    mode.add_argument("--publish",metavar="RUNTIME_COMMIT")
    args=parser.parse_args()
    if args.baseline:
        preflight()
    elif args.objects:
        runtime_objects(args.objects)
    elif args.check_o3:
        check_o3()
    elif args.publish:
        package()
        INDEX.write_bytes(canonical(audit(args.publish))+b"\n")
        print("Packaged both runtime versions and verified the O4 build manifest")
    else:
        assert read_json(INDEX)==audit(read_json(INDEX)["release"])
        print("Accepted O4 archive, runtime origins, search counts and both extracted CJ1 programs")
