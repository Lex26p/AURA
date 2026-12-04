"""Verify and execute both revisions of the Q8 experiment from its portable archive."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, check, check_build_id, digest, write_archive
from r16_suite import ROOT, EVIDENCE, load, sha
from r19_delivery import checksums
from r19_numeric import observe


BASE="3b5b941e8a1b80082f49373e765c8ee4aa7c0248"
DEST=ROOT/"evidence/optimization"
PRODUCTS=ROOT/"build/core1/o6/bench"
BUNDLE=DEST/"o6-products.zip"
INDEX=DEST/"o6-build-manifest.json"
WORDS=[3,(1<<64)-1,2,5,1,7,2,3]
STATES={"original":[0,2,1,7,2,8],"edited":[0,2,1,8,2,10]}


def git(*args,data=None):
    return subprocess.check_output(["git",*args],input=data,cwd=ROOT)


def git_sources(ref,names):
    ordered=sorted(names)
    request="".join(f"{ref}:{name}\n" for name in ordered).encode()
    stream=BytesIO(git("cat-file","--batch",data=request))
    result={}
    for name in ordered:
        oid,kind,size=stream.readline().split()
        check(kind==b"blob",name)
        result[name]=digest(stream.read(int(size)))
        check(stream.read(1)==b"\n",oid)
    return result


def package():
    data={"seed.tar.gz":(PRODUCTS/"seed.tar.gz").read_bytes()}
    for variant in ("base","candidate"):
        for state in STATES:
            folder=PRODUCTS/variant/state
            manifest=load(folder/"program.manifest.json")
            project=load(folder/"revision.json")
            names=["program","program.manifest.json","revision.json"]
            names.extend(part+".json" for part in project["files"])
            names += ["program.build/"+part for part in manifest["intermediates"]]
            names += ["source/"+(project["entryFile"] if leaf=="project" else leaf) for leaf in project["sources"]]
            for path in names:
                data[f"{variant}/{state}/{path}"]=(folder/path).read_bytes()
    write_archive(BUNDLE,data)


def verify_product(z,variant,state,work):
    def raw(path):
        return z.read(f"{variant}/{state}/{path}")
    receipt=json.loads(raw("revision.json"))
    rid=digest(b"aura:ai:revision:1\0"+canonical(receipt))
    m=json.loads(raw("program.manifest.json"))
    check_build_id(m,b"aura:core1-program:build:1\0")
    check(m["buildID"]==receipt["buildID"] and m["artifactHash"]==receipt["artifactHash"]==digest(raw("program")),rid)
    check(m["sourceHash"]==receipt["sourceHash"] and receipt["sources"]==m["sourceFiles"],rid)
    for name,expected in m["intermediates"].items():
        check(digest(raw("program.build/"+name))==expected,name)
    for name,expected in m["sourceFiles"].items():
        check(digest(raw("source/"+(receipt["entryFile"] if name=="project" else name)))==expected,name)
    for name,pin in receipt["files"].items():
        check(digest(raw(name+".json"))==pin,name)
    check(digest(raw("program.build/resolved.cj1"))==m["sourceHash"],rid)
    check(digest(raw("program.build/semantic-plan.json"))==receipt["files"]["plan"],rid)
    program=work/"program"
    program.write_bytes(raw("program"))
    program.chmod(0o755)
    public=observe(program,WORDS,STATES[state])
    index=json.loads(raw("index.json"))
    check(index["project"]==receipt["project"],rid)
    return {"revision":rid,"parent":receipt["parent"],"workspace":receipt["project"],"elf":sha(program),
            "buildID":m["buildID"],"sourceHash":m["sourceHash"],"sources":m["sourceFiles"],"index":receipt["files"]["index"],
            "nodes":len(index["nodes"]),"edges":len(index["edges"]),"analysis":json.loads(raw("analysis.json")),
            "diff":receipt["files"]["diff"],
            "provenance":m["intermediates"]["provenance.json"],"observed":public["actual"]},json.loads(
                raw("program.build/provenance.json"))["environment"]["repo"]


def audit(release):
    check(re.fullmatch("[0-9a-f]{40}",release),"producer revision")
    subprocess.run(["git","merge-base","--is-ancestor",BASE,release],cwd=ROOT,check=True)
    historical=EVIDENCE/"r19-q8-products.zip"
    history=load(EVIDENCE/"r19-ai.json")
    check(sha(historical)==load(EVIDENCE/"r19-build-manifest.json")["archives"][historical.name],"R19 archive")
    products={}
    with ZipFile(historical) as old, ZipFile(BUNDLE) as z, TemporaryDirectory(prefix="aura-o6-check-") as tmp:
        checksums(old)
        checksums(z)
        historic=old.read("q8/program")
        check(digest(historic)==history["elf"],"R19 Q8")
        snapshot=z.read("seed.tar.gz")
        with tarfile.open(fileobj=BytesIO(snapshot),mode="r:gz") as saved:
            seed=json.load(saved.extractfile("seed/change.json"))
            pointer=saved.getmember("seed/workspace/current")
            check(pointer.issym() and pointer.linkname=="revisions/"+seed["baseRevision"][7:],"seed revision")
            path="seed/workspace/"+pointer.linkname+"/revision.json"
            check(saved.extractfile(path).read()==z.read("base/original/revision.json"),"seed record")
        for variant,ref in (("base",BASE),("candidate",release)):
            products[variant]={}
            repo={}
            for state in STATES:
                product,pins=verify_product(z,variant,state,Path(tmp))
                check(all(k not in repo or repo[k]==v for k,v in pins.items()),"producer identities")
                repo.update(pins)
                products[variant][state]=product
            check(repo==git_sources(ref,repo),"measured producer "+variant)
            a,b=(products[variant][key] for key in STATES)
            check(a["revision"]==b["parent"] and a["workspace"]==b["workspace"],"R -> R'")
            check(b["sourceHash"]==history["history"][0]["sourceHash"],"R19 edited model")
            check(a["sourceHash"]==history["history"][1]["sourceHash"],"R19 original model")
            check(set(b["analysis"]["analyzed"])=={"combine","main","sumValues"} and
                  set(b["analysis"]["reused"])=={"decode","encode","groupRecords"},"instance decisions")
    for state in STATES:
        a,b=(products[v][state] for v in ("base","candidate"))
        for key in ("elf","sourceHash","sources","index","analysis","diff","workspace","revision","buildID"):
            check(a[key]==b[key],state+" "+key)
    check(products["base"]["original"]["revision"]==seed["baseRevision"] and
          products["base"]["original"]["elf"]==seed["originalELF"],"shared seed")
    prior=[DEST/f"o{n}-build-manifest.json" for n in (2,3,4,5)]+[EVIDENCE/"r17-build-manifest.json",
            EVIDENCE/"r19-build-manifest.json",EVIDENCE/"r19-ai.json"]
    fingerprints={p.relative_to(ROOT).as_posix():sha(p) for p in prior}
    check(git_sources(BASE,fingerprints)==fingerprints,"historical qualifications")
    tools=sorted((ROOT/"tests/core1").glob("o6_*.py"))+sorted((ROOT/"research/optimization/o6").glob("*.py"))
    required={"admission","index","objects","projections","get-base","get-candidate","get-pairs","controls",
              "provider","comparison","base-warmup","view-integrity"}
    for variant,ref in (("base",BASE),("candidate",release)):
        prefix="native/core1-compiler/"
        series_modes={"ordinary":"ABC","paired":"AAAAABBAAB","diagnostic":"A","diagnostic-prefix":"C"}
        if variant=="base":
            series_modes["warmup"]="A"
        for series,modes in series_modes.items():
            name=variant+"-"+series
            required.add(name)
            trace=load(DEST/f"o6-{name}.json")
            pins={prefix+k:v for k,v in trace["compilerSources"].items()}
            check(git_sources(ref,pins)==pins,"wire producer "+name)
            check(trace["seed"]==seed and trace["baseline"]==BASE and trace["variant"]==variant and
                  trace["series"]==series,"wire seed "+name)
            check("".join(run["mode"] for run in trace["runs"])==modes,"wire coverage "+name)
            for run in trace["runs"]:
                product=products[variant]["edited"]
                actions=["Inspect","Query","Query","Get"]
                if run["mode"]=="C":
                    actions.append("Get")
                if series!="paired":
                    actions+=["Validate"]*(2 if run["mode"]=="C" else 1)
                    check(run["R"]==seed["baseRevision"] and
                          run["proposal"]==digest(canonical(seed["changes"])),"measured intent "+name)
                if series not in ("paired","diagnostic-prefix"):
                    actions+=["Patch","Diff","History","Build","Verify"]
                    check((run["edited"],run["elf"],run["buildID"])==
                          (product["revision"],product["elf"],product["buildID"]),"wire product "+name)
                check([row["operation"] for row in run["rows"]]==actions,"wire order "+name)
                after_patch=False
                for row in run["rows"]:
                    after_patch=after_patch or row["operation"]=="Patch"
                    wanted=product["revision"] if after_patch else seed["baseRevision"]
                    check(row["revision"]==wanted,"wire revision "+name)
                    if row["operation"] in ("Validate","Patch"):
                        check(row["request"]["changes"]==seed["changes"] and
                              row["request"]["baseRevision"]==seed["baseRevision"],"wire changes "+name)
    qualification=load(DEST/"o6-index.json")
    indexer="native/core1-compiler/ai_index.py"
    for key,ref in (("oldIndexer",BASE),("candidateIndexer",release)):
        check(git_sources(ref,[indexer])[indexer]==qualification[key],key)
    check(qualification["comparison"]["indexHash"]==products["candidate"]["edited"]["index"],"qualified index")
    check(qualification["comparison"]["diffHash"]==products["candidate"]["edited"]["diff"],"qualified diff")
    for name,driver in (("controls","o6_controls.py"),("provider","o6_controls_provider.py")):
        receipt=load(DEST/f"o6-{name}.json")
        check(receipt["status"]=="Accepted" and receipt["test"]==sha(ROOT/"tests/core1"/driver),name)
    controls=load(DEST/"o6-controls.json")
    pins={"native/core1-compiler/"+k:v for k,v in controls["implementation"].items()}
    check(git_sources(release,pins)==pins,"control producer")
    history_pins={(EVIDENCE/k).relative_to(ROOT).as_posix():v for k,v in controls["historical"].items()}
    check(git_sources(BASE,history_pins)==history_pins and
          all(sha(ROOT/k)==v for k,v in history_pins.items()),"prior diagnostic receipts")
    for name in required:
        check((DEST/f"o6-{name}.json").is_file(),name)
    sys.path.insert(0,str(ROOT/"research/optimization/o6"))
    from summary import comparison
    check(comparison()==load(DEST/"o6-comparison.json"),"published measurement totals")
    measurements={p.name:sha(p) for p in sorted(DEST.glob("o6-*.json")) if p!=INDEX}
    return {"format":"AURA.O6.Delivery/1","baseline":BASE,"release":release,"archive":sha(BUNDLE),
            "products":products,"seed":digest(snapshot),"historical":{"archive":sha(historical),"editedElf":history["elf"]},
            "observations":measurements,"tools":{p.relative_to(ROOT).as_posix():sha(p) for p in tools},
            "previous":fingerprints}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",metavar="CODE_COMMIT")
    options=parser.parse_args()
    if options.publish:
        package()
        INDEX.write_bytes(canonical(audit(options.publish))+b"\n")
    else:
        expected=load(INDEX)
        check(audit(expected["release"])==expected,"O6 build manifest")
    print("Verified both Q8 revisions for each producer, source provenance, executable results and evidence hashes.")
