"""Package O7 measurements and verify the optional Q4 distribution against its R16 parent."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

HERE=Path(__file__).resolve().parents[2]/"research/optimization/o7"
sys.path.insert(0,str(HERE))
from inputs import BASE, DEST, OUT, ROOT, canonical, check, checksums, digest, load, restore, save, sha
from inventory import measure
from symbols import allocated_equal
from allocation_package import write_archive


DIST=DEST/"o7-q4-distribution.zip"
PRODUCTS=DEST/"o7-link-products.zip"
MANIFEST=DEST/"o7-build-manifest.json"
MAPS=DEST/"o7-link-maps.zip"
MODES=("base","sections","gc")
REFERENCE={"q1":([3,(1<<64)-1,2,5,1,7,2,3],[0,2,1,7,2,8]),
           "q4":([4,*range(1,9)],[1,9,0,1,4,9,16,25,36,49,64,3,7,0,9,0,0]),
           "q5":([0],[10,47,1])}


def run_image(path,client):
    words,expected=REFERENCE[client]
    raw=struct.pack(f"<{len(words)}Q",*words)
    run=subprocess.run([path],input=raw,capture_output=True,timeout=30,check=True)
    check(run.stdout==struct.pack(f"<{len(expected)}Q",*expected) and not run.stderr,client+" output")


def distribution_record(product,child):
    return {"format":"AURA.O7.Q4Distribution/1","parentBuildID":product["buildID"],
            "parentELF":product["elf"],"parentManifest":product["manifest"],"parentArchive":product["archive"],
            "parentArchiveHash":product["archiveHash"],"derivedELF":digest(child),
            "transform":["strip","--strip-all"],"stripHash":load(DEST/"o7-inputs.json")["host"]["tools"]["strip"]["sha256"]}


def check_child(child,product,work):
    parent=OUT/"inputs/q4/program"
    check(sha(parent)==product["elf"],"trusted Q4 parent")
    study=load(DEST/"o7-symbols.json")
    check(digest(child)==study["derivedELF"] and product["buildID"]==study["parentBuildID"],"qualified derivative")
    source=ROOT/"examples/process-scheduler/squares-project.cj1"
    cmd=["sh",ROOT/"aura","verify",parent,"--source",source,"--build-id",product["buildID"]]
    report=json.loads(subprocess.check_output(cmd,timeout=300))
    check(report["status"]=="Accepted" and report["artifactHash"]==product["elf"] and
          report["buildID"]==product["buildID"],"live R16 parent")
    regenerated=work/"regenerated"
    stripper=Path(shutil.which("strip")).resolve(strict=True)
    record=distribution_record(product,child)
    check(sha(stripper)==record["stripHash"],"GNU strip identity")
    subprocess.run([stripper,"--strip-all","-o",regenerated,parent],check=True)
    check(regenerated.read_bytes()==child,"distribution differs from verified parent transformation")
    check(allocated_equal(parent.read_bytes(),child)==study["changedLoadedFileOffsets"],"loaded image")
    run_image(regenerated,"q4")
    return record


def modes(client):
    return MODES if client=="q1" else (*MODES,"gc-retain-unknown")


def package(inputs):
    child=(OUT/"symbols/q4-stripped").read_bytes()
    record=distribution_record(inputs["q4"],child)
    write_archive(DIST,{"q4/program":child,"q4/parent.json":canonical(record)})
    variants={}
    for client in REFERENCE:
        for mode in modes(client):
            if mode=="base":
                continue  # the exact base already ships in its pinned historical archive
            folder=OUT/"link"/client/mode
            for name in ("program","structured.o","structured.s"):
                variants[f"{client}/{mode}/{name}"]=(folder/name).read_bytes()
    write_archive(PRODUCTS,variants)


def audit(inputs):
    check(inputs==load(DEST/"o7-inputs.json")["products"],"historical inputs")
    base=load(DEST/"o7-elf-base.json")["products"]
    variants=load(DEST/"o7-elf-variants.json")["products"]
    link=load(DEST/"o7-link.json")
    check(sha(MAPS)==link["maps"]["sha256"],"maps archive")
    reach=load(DEST/"o7-reachability.json")["products"]
    outputs={}
    with ZipFile(PRODUCTS) as products, ZipFile(MAPS) as maps, TemporaryDirectory(prefix="aura-o7-audit-") as tmp:
        checksums(products)
        checksums(maps)
        work=Path(tmp)
        with ZipFile(DIST) as dist:
            checksums(dist)
            child=dist.read("q4/program")
            record=check_child(child,inputs["q4"],work)
            check(dist.read("q4/parent.json")==canonical(record),"distribution receipt")
        for client in REFERENCE:
            machine=load(OUT/"inputs"/client/"program.build/native-machine.json")["functions"]
            for mode in modes(client):
                tag=f"{client}/{mode}"
                info=link["conservative"][client] if mode=="gc-retain-unknown" else link["clients"][client][mode]
                check(digest(maps.read(tag+"/link.map"))==info["ldMap"],tag+" map")
                check(digest(maps.read(tag+"/map-inputs.json"))==info["mapInventory"],tag+" input sections")
                if mode=="base":
                    raw=(OUT/"inputs"/client/"program").read_bytes()
                else:
                    raw=products.read(tag+"/program")
                    for name,key in (("structured.o","structuredObject"),("structured.s","assembly")):
                        check(digest(products.read(tag+"/"+name))==info[key],tag+" "+name)
                check(digest(raw)==info["elf"]==variants[client][mode]["sha256"],tag)
                path=work/"program"
                path.write_bytes(raw)
                path.chmod(0o755)
                metrics=measure(path,machine)
                published=variants[client][mode]
                check(all(metrics[k]==published[k] for k in metrics),tag+" loader and symbols")
                for group,field in (("retained","applicationPresent"),("removed","applicationAbsent")):
                    symbols={machine[definition]["symbol"] for definition in info[group]}
                    check(symbols==set(metrics[field]),tag+" "+group+" symbols")
                check(set(info["removed"])<=set(reach[client]["missingClosedPaths"]),tag+" GC classification")
                if mode!="gc":
                    check(not info["removed"],tag+" retained definitions")
                if mode=="base":
                    check(base[client]["archive"]==published,tag+" reproduced baseline")
                run_image(path,client)
                outputs[tag]={"elf":info["elf"],"object":info["structuredObject"],"bytes":len(raw),
                              "retained":len(info["retained"]),"rootPolicy":mode}
    evidence={p.name:sha(p) for p in sorted(DEST.glob("o7-*.json")) if p!=MANIFEST}
    required=("inputs","elf-base","elf-variants","link","reachability","icf","runtime","symbols",
              "validation-stock","validation-variants","validation-retained","validation-negative",
              "validation-pairs","validation-generics","validation-q4-parent","distribution-cost")
    check(all("o7-"+tag+".json" in evidence for tag in required),"qualification receipts")
    previous=[DEST/f"o{i}-build-manifest.json" for i in range(2,7)]+[
        ROOT/f"evidence/core1/r{i}-build-manifest.json" for i in (16,17,19)]
    previous_pins={p.relative_to(ROOT).as_posix():sha(p) for p in previous}
    from o6_delivery import git_sources
    check(git_sources(BASE,previous_pins)==previous_pins,"previous releases")
    scripts=sorted(HERE.glob("*.py"))+sorted((ROOT/"tests/core1").glob("o7_*.py"))
    accepted=load(DEST/"o7-validation-stock.json")
    for client in REFERENCE:
        verified=accepted["R16"][client]["verified"]
        check(verified["status"]=="Accepted" and verified["artifactHash"]==inputs[client]["elf"],
              client+" current R16 identity")
    expected=[inputs["q1"]["elf"],inputs["q4"]["elf"]]
    sessions=[accepted["R17"],load(DEST/"o7-validation-q4-parent.json")["r17"]]
    for session,elf in zip(sessions,expected,strict=True):
        check([r["action"] for r in session["operations"]]==["Init","Build","Verify"] and
              session["clean"]["identical"] and session["clean"]["elf"]==elf and
              all(r["elf"]==elf for r in session["operations"]),"R17 "+elf)
    return {"format":"AURA.O7.Delivery/1","base":BASE,"target":"linux-x86_64-sysv","inputs":inputs,
            "distribution":record,"archives":{p.name:{"sha256":sha(p),"bytes":p.stat().st_size}
            for p in (PRODUCTS,DIST,MAPS)},"measurements":evidence,"linkProducts":outputs,
            "previous":previous_pins,"tools":{p.relative_to(ROOT).as_posix():sha(p) for p in scripts}}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    group=cli.add_mutually_exclusive_group()
    group.add_argument("--publish",action="store_true")
    group.add_argument("--check-distribution",type=Path,metavar="Q4_ELF")
    args=cli.parse_args()
    inputs=restore()
    if args.check_distribution:
        with TemporaryDirectory() as tmp:
            result=check_child(args.check_distribution.read_bytes(),inputs["q4"],Path(tmp))
        check(result==load(MANIFEST)["distribution"],"published parent and derivative")
        print("Verified Q4 distribution, parent R16, loaded bytes and execution.")
    else:
        if args.publish:
            package(inputs)
            save(MANIFEST,audit(inputs))
        else:
            check(audit(inputs)==load(MANIFEST),"O7 build manifest")
        print("Verified source products, GNU maps, eleven Linux ELFs, Q4 distribution and qualification receipts.")
