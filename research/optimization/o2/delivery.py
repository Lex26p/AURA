"""Package and independently audit the O2 measured products, raw traces and source identities."""
import argparse
from collections import Counter
from functools import cache
from io import BytesIO
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from bench import BASE, EDIT, HERE, OUT, R19, RESULT_BUILD, ROOT, digest, load
from matrix import FILES, ORDER
from observe import summarize
from allocation_package import canonical, check_build_id, write_archive


DEST = OUT.parent
PRODUCTS = DEST/"o2-products.zip"
MANIFEST = DEST/"o2-build-manifest.json"
SCRATCH = RESULT_BUILD
TRACE_RUNS = {f"{label}-{case}" for label in ("base-profile-cold",*(v+"-paired-trace-cold" for v in ORDER[1:])) for case in "AB"}
SCHEDULE = {f"{variant}-{block}-{mode}-{case}"
            for variant in ORDER for case in "AB"
            for block,modes in ([("initial",("cold","warm","repeat")),("paired",("repeat",))] if variant=="base"
                                else [("paired",("cold","warm","repeat") if variant=="all" else ("cold","warm"))])
            for mode in modes} | TRACE_RUNS
CONTROLS = {"o2-machine":"o2_machine","o2-backend-before":"o2_backend_io",
            "o2-backend-after":"o2_backend_io","o2-compatibility":"o2_qualification"}


def check(value, what):
    if not value:
        raise ValueError("O2 delivery mismatch: "+str(what))


def git(*args, data=None):
    return subprocess.check_output(["git",*args],cwd=ROOT,input=data)


@cache
def tree(ref):
    records = git("ls-tree","-rz",ref).decode().split("\0")
    return {line.split("\t")[1]:line.split("\t")[0].split()[2] for line in records if line}


def git_hashes(ref, paths):
    """Read each distinct Git object in one batch (paths can be shared across products)."""
    ids = {path:tree(ref)[path] for path in paths}
    objects = sorted(set(ids.values()))
    stream = BytesIO(git("cat-file","--batch",data=("\n".join(objects)+"\n").encode()))
    pins = {}
    for oid in objects:
        actual,kind,size = stream.readline().decode().split()
        check((actual,kind)==(oid,"blob"),oid)
        pins[oid] = digest(stream.read(int(size)))
        check(stream.read(1)==b"\n",oid)
    return {path:pins[oid] for path,oid in ids.items()}


def commits(release):
    check(re.fullmatch(r"[0-9a-f]{40}", release), "supply the full measured release commit SHA")
    subprocess.run(["git","merge-base","--is-ancestor",BASE,release],cwd=ROOT,check=True)
    history = git("rev-list","--reverse","--first-parent",BASE+".."+release).decode().split()
    files = {f"native/core1-compiler/{name}":variant for variant,names in FILES.items() for name in names}
    stages = {"base":BASE}
    start = 0
    for pos,variant in enumerate(ORDER[1:],1):
        expected = {f:tree(release if ORDER.index(first)<=pos else BASE)[f] for f,first in files.items()}
        found = next((i for i in range(start,len(history)) if all(tree(history[i])[f]==v for f,v in expected.items())),None)
        check(found is not None,variant+" has no matching commit")
        stages[variant] = history[found]
        start = found+1
    check(stages["all"]==release,"release must be the commit of the final measured candidate")
    return stages


def host_key(ref):
    paths = [p for p in tree(ref) if re.fullmatch(r"native/core1-compiler/[^/]+\.py",p)]
    names = {Path(p).name:v for p,v in git_hashes(ref,paths).items()}
    return digest(json.dumps(names,sort_keys=True).encode())[7:]


def current_environment():
    env = {"system":platform.system(),"architecture":platform.machine(),"kernel":platform.release(),
           "distribution":platform.freedesktop_os_release()["PRETTY_NAME"],"python":platform.python_version()}
    check((env["system"],env["architecture"])==("Linux","x86_64"),env)
    paths = {n:Path(shutil.which(n)).resolve() for n in ("as","cc","ld","nm","objdump","readelf")}
    paths["python"] = Path(sys.executable).resolve()
    for name in ("cc1","collect2"):
        paths[name] = Path(subprocess.check_output([paths["cc"],"-print-prog-name="+name],text=True).strip())
    env["tools"] = {n:digest(p.read_bytes()) for n,p in paths.items()}
    env["versions"] = {n:subprocess.check_output([paths[n],"--version"],text=True).splitlines()[0]
                       for n in ("as","cc","ld","nm","objdump","readelf")}
    return env


def package(path):
    files = {"environment.json":canonical(current_environment())}
    for name in sorted(TRACE_RUNS):
        directory = SCRATCH/"trace"/name
        for raw in directory.iterdir():
            check(re.fullmatch(r"(kernel|python-\d+)\.json",raw.name),raw.name)
            files["trace/"+name+"/"+raw.name] = raw.read_bytes()
    for variant in ("base","all"):
        for case in "AB":
            prefix = f"{variant}/{case}/"
            directory = SCRATCH/"products"/prefix
            for item in directory.iterdir():
                check(item.is_file(),item)
                files["products/"+prefix+item.name] = item.read_bytes()
    write_archive(path,files)


def verified_entries(z):
    sums = {}
    for line in z.read("SHA256SUMS").decode().splitlines():
        h,name = line.split("  ",1)
        check(name not in sums and digest(z.read(name))=="sha256:"+h,name)
        sums[name] = "sha256:"+h
    check(sorted(z.namelist())==sorted([*sums,"SHA256SUMS"]), "archive entries")
    return sums


def source_models():
    previous = json.loads(git("show",BASE+":evidence/core1/r19-build-manifest.json"))
    check(digest((R19/"r19-g01-products.zip").read_bytes())==previous["archives"]["r19-g01-products.zip"]
          and digest((R19/"r19-g01.json").read_bytes())==previous["tests"]["g01"]["sha256"],"published G01 inputs")
    with ZipFile(R19/"r19-g01-products.zip") as old:
        pmm = old.read("physical/program.build/resolved.cj1")
    path = "examples/flow/group-u64.cj1"
    model = json.loads(git("show",BASE+":"+path))
    original = [json.loads(git("show",BASE+":examples/flow/"+row["source"])) for row in model["modules"]]
    fn, = (f for m in original for f in m["functions"] if f["id"]=="sumValues")
    check(fn["body"]==[["return",["record","Value",["+","x.n","y.n"]]]],"original sumValues")
    fn["body"][0][1][2] = EDIT
    model["modules"] = original
    return {"A":digest(pmm),"B":digest(canonical(model))}


def product(z,prefix,env,model_hash):
    m = json.loads(z.read(prefix+"program.manifest.json"))
    check_build_id(m,b"aura:core1-program:build:1\0")
    raw = z.read(prefix+"program")
    check(raw[:7]==b"\x7fELF\x02\x01\x01" and int.from_bytes(raw[18:20],"little")==62
          and digest(raw)==m["artifactHash"],prefix+"ELF")
    inputs = {p for p in m["intermediates"] if p.startswith("input-") and p.endswith(".cj1")}
    parts = inputs|{"resolved.cj1","structured.s","structured.o","provenance.json"}
    names = {n[len(prefix):] for n in z.namelist() if n.startswith(prefix)}
    check(names==parts|{"program","program.manifest.json"},prefix+"files")
    for name in parts:
        check(digest(z.read(prefix+name))==m["intermediates"][name],prefix+name)
    check(m["sourceHash"]==m["intermediates"]["resolved.cj1"]==model_hash,prefix+"resolved source")
    check(m["sourceFiles"]["project"]==m["intermediates"]["input-project.cj1"]
          and Counter(m["sourceFiles"].values())==Counter(m["intermediates"][p] for p in inputs),prefix+"source pins")
    provenance = json.loads(z.read(prefix+"provenance.json"))["environment"]
    check(provenance["tools"]==env["tools"] and provenance["native"]==m["compiler"]["artifactHash"],prefix+"tool pins")
    check(m["consistency"]["provenance"]==m["intermediates"]["provenance.json"],prefix+"provenance binding")
    row = {"elf":m["artifactHash"],"buildID":m["buildID"],"compiler":m["compiler"],"target":m["target"],
           "machine":{k:m["intermediates"][k] for k in ("structured.s","structured.o")},
           "sourceFiles":m["sourceFiles"],"resolved":m["sourceHash"],"manifest":prefix+"program.manifest.json"}
    return row,provenance["repo"]


def runs(z,stages,products):
    actual = {p.stem:p for p in OUT.glob("*.json")}
    check(actual.keys()>=SCHEDULE,"missing measured runs "+str(sorted(SCHEDULE-actual.keys())))
    expected_words = sum(load(R19/"r19-g01.json")["expected"]["replies"],[])
    result = {}
    traces = {}
    pins = {v:host_key(ref) for v,ref in stages.items()}
    with TemporaryDirectory(prefix="aura-o2-read-trace-") as tmp:
        for name,path in sorted(actual.items()):
            row = load(path)
            v,case = row["variant"],row["case"]
            check(name=="-".join((v,row["block"],row["mode"],case)) and case in ("A","B"),name)
            check(row["hostSourcesHash"]==pins[v],name+" producer")
            base = products["base/"+case]
            check(all(row[k]==base[k] for k in ("machine","elf","sourceFiles")),name+" machine/source identity")
            if v in ("base","all"):
                check(row["buildID"]==products[v+"/"+case]["buildID"],name+" build identity")
            check(all(row["metrics"][k]>0 for k in ("wallNs","cpuUs","rssPeakSampleBytes","cgroupMemoryPeakBytes")),name+" metrics")
            obs = row["observed"]
            check(obs["words"]==(expected_words if case=="A" else [0,2,1,8,2,10]),name+" observed")
            if case=="B":
                change, = obs["request"]["changes"]
                check(change["op"]=="replace" and change["value"]==EDIT and obs["request"]["action"]=="Patch"
                      and obs["analysis"]["analyzed"]==["sumValues"] and obs["analysis"]["reused"],name+" edit")
            check(row["instrumented"]==(name in TRACE_RUNS),name+" trace marker")
            if row["instrumented"]:
                directory = Path(tmp)/name
                directory.mkdir()
                prefix = "trace/"+name+"/"
                members = [k for k in z.namelist() if k.startswith(prefix)]
                for k in members:
                    leaf = k[len(prefix):]
                    check(re.fullmatch(r"(kernel|python-\d+)\.json",leaf),k)
                    (directory/leaf).write_bytes(z.read(k))
                check(row["trace"]==summarize(directory),name+" raw trace reconstruction")
                traces[name] = sorted(members)
            result[name] = digest(path.read_bytes())
    return result,traces


def controls(products,release):
    pins = {}
    data = {}
    for name,script in CONTROLS.items():
        p = DEST/(name+".json")
        oracle = ROOT/"tests/core1"/(script+".py")
        data[name] = load(p)
        check(data[name]["test"]==digest(oracle.read_bytes()),name+" executed oracle")
        pins[p.name] = {"sha256":digest(p.read_bytes()),"oracle":oracle.relative_to(ROOT).as_posix(),"oracleHash":data[name]["test"]}
    qa = data["o2-compatibility"]
    for name,case in (("pmm","A"),("q8","B")):
        run = qa[name]
        p = products["all/"+case]
        check(run["status"]=="Accepted" and not run["diagnostics"] and (run["artifactHash"],run["buildID"])==(p["elf"],p["buildID"]),name)
    check(qa["priorVerifiedAfterRefusal"] and qa["negative"]=="ObjectIdentity" and qa["conflict"]=="RevisionConflict"
          and qa["independentFull"]["identical"] and qa["independentFull"]["elf"]==products["all/B"]["elf"]
          and qa["editedWords"]==[0,2,1,8,2,10] and qa["originalWords"]==[0,2,1,7,2,8],"atomic publication")
    machine = data["o2-machine"]
    modules = {"native/core1-compiler/"+name+".py":h for name,h in machine["candidateModules"].items()}
    check(modules==git_hashes(release,modules),"native verifier used by negative controls")
    before,after = (machine["results"][k] for k in ("baseline","candidate"))
    check(machine["baseline"]==BASE and machine["elf"]==products["all/A"]["elf"],"G01 control")
    check(before["rejected"]==after["rejected"] and len(after["rejected"])>=12 and before["verified"]==after["verified"],
          "machine negative scenarios")
    b,a = before["counts"],after["counts"]
    check(b["rangeDigest"]==a["rangeDigest"] and b["rangeBytes"]==a["rangeBytes"]
          and b["rangeComparisons"]==a["rangeComparisons"] and b["fullSliceBytes"]>a["fullSliceBytes"]==0
          and b["ownerComparisons"]>a["ownerComparisons"]==0 and a["indexBuilds"]==1,"machine coverage")
    b,a = (data["o2-backend-"+n] for n in ("before","after"))
    check(a["duplicate"]["code"]==b["duplicate"]["code"]=="DuplicateDefinition" and a["emission"].keys()==b["emission"].keys(),"emitter cases")
    for name,old in b["emission"].items():
        check(all(a["emission"][name][k]==old[k] for k in ("elf","assembly","object","plan","source")),name)
    for run in (b["elfIO"],a["elfIO"]):
        check(run["guards"]["valid"]["status"]=="Accepted" and all(v["status"]=="BackendIdentity"
              for k,v in run["guards"].items() if k!="valid"),"ELF mismatch decisions")
        check(run["replacementAfterPrefix"]["publication"]==run["replacementAfterHash"]==run["replacementDuringCopy"]=="ELFIdentity",
              "replacement rejected before publication")
    return pins


def audit(path,release):
    stages = commits(release)
    models = source_models()
    producers,products = {},{}
    with ZipFile(path) as z:
        sums = verified_entries(z)
        env = json.loads(z.read("environment.json"))
        for v in ("base","all"):
            hosts = {}
            for case in "AB":
                key = v+"/"+case
                products[key],repo = product(z,"products/"+key+"/",env,models[case])
                for f,h in repo.items():
                    check(hosts.setdefault(f,h)==h,key+" "+f)
            check(git_hashes(stages[v],hosts)==hosts,v+" compiler source origins")
            producers[v] = hosts
        receipts,traces = runs(z,stages,products)
        check(set(sums)=={"environment.json"}|{p for group in traces.values() for p in group}
              |{p for p in sums if any(p.startswith("products/"+pair+"/") for pair in products)},"unexpected zip content")
    harness = {p.relative_to(ROOT).as_posix():digest(p.read_bytes()) for p in
               (HERE/"bench.py",HERE/"matrix.py",HERE/"observe.py",HERE/"observer/sitecustomize.py",
                HERE/"observe-linux.c",HERE/"delivery.py")}
    return {"format":"AURA.O2.Delivery/1","baseline":BASE,"release":release,"commits":stages,"environment":env,
            "archive":{"name":PRODUCTS.name,"sha256":digest(path.read_bytes()),"files":sums},"products":products,
            "sourceModels":models,"producerFiles":producers,"observations":receipts,"rawTraces":traces,
            "controls":controls(products,release),"reproductionTools":harness}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",action="store_true",help="package finished runs and write the audited manifest")
    parser.add_argument("--release",help="full Git commit SHA of the measured candidate (required to publish)")
    args = parser.parse_args()
    if args.publish:
        if not args.release:
            parser.error("--publish requires --release")
        with TemporaryDirectory(prefix=".o2-delivery-",dir=DEST) as temp:
            staged = Path(temp)/PRODUCTS.name
            package(staged)
            record = canonical(audit(staged,args.release))+b"\n"
            index = Path(temp)/MANIFEST.name
            index.write_bytes(record)
            os.replace(staged,PRODUCTS)
            os.replace(index,MANIFEST)
    else:
        published = load(MANIFEST)
        check(not args.release or args.release==published["release"],"expected release")
        check(canonical(audit(PRODUCTS,published["release"]))+b"\n"==MANIFEST.read_bytes(),MANIFEST)
    print("Verified O2 cumulative revisions, measured inputs, raw traces, four machine products and negative controls.")


if __name__=="__main__":
    main()
