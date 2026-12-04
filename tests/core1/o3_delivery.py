"""Package or independently audit the before/after O3 binaries and their measurements."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, check_build_id, digest, write_archive
from o3_build import BASE, OUT, REPORT, ROOT, SOURCES, load, sha, write
from delivery import git_hashes, verified_entries


ARCHIVE = REPORT/"o3-products.zip"
INDEX = REPORT/"o3-build-manifest.json"
VARIANTS = ("base","candidate")
CONTROLS = ("o3-clients.json","o3-proofs.json","o3-compatibility.json")
SYMBOL = "aura_place_656e636f6465"


def disassembly(image):
    # Use a fixed display name so the complete listing can be reproduced from the ZIP.
    return subprocess.check_output(["objdump","-dw","--disassemble="+SYMBOL,image.name],cwd=image.parent)


def machine(listing, size):
    code = []
    for line in listing.decode("ascii").splitlines():
        parts = line.split("\t")
        if len(parts)==3 and re.fullmatch(r"\s*[0-9a-f]+:",parts[0]):
            raw = bytes.fromhex(parts[1])
            op, *tail = parts[2].split(maxsplit=1)
            code.append((raw,op,tail[0] if tail else ""))
    extent = sum(len(raw) for raw,_,_ in code)
    assert extent==size and code
    (frame,) = [int(args.split(",")[0][1:],0) for _,op,args in code if op=="sub" and args.endswith(",%rsp")]
    return {"instructions":len(code),"codeBytes":extent,"frameBytes":frame,
            "rbpMovLoads":sum(op=="mov" and "(%rbp)," in args for _,op,args in code),
            "rbpMovStores":sum(op=="mov" and args.endswith("(%rbp)") for _,op,args in code),
            "rbpLea":sum(op=="lea" and "(%rbp)," in args for _,op,args in code),
            # Exclude the verified six-instruction ABI prologue (argv[0] is an address).
            "wordReads":sum(op=="mov" and args=="(%rsi),%rax" for _,op,args in code[6:]),
            "wordWrites":sum(op=="mov" and args=="%rax,(%rdi)" for _,op,args in code[6:]),
            "calls":sum(op=="call" for _,op,_ in code)}


def pack():
    files = {}
    for variant in VARIANTS:
        for case,name in SOURCES.items():
            key = variant+"/"+case+"/"
            path = OUT/variant/case
            image = path/"program"
            files[key+"encode.objdump"] = disassembly(image)
            for item in sorted(path.rglob("*")):
                if item.is_file() and (item.name.startswith("trial-") or item.name.startswith("program")
                                       or item.parent.name=="program.build"):
                    files[key+item.relative_to(path).as_posix()] = item.read_bytes()
            source = ROOT/"examples/flow"/(name+".cj1")
            files[key+"source/"+source.name] = source.read_bytes()
            for mod in load(source)["modules"]:
                if "source" in mod:
                    files[key+"source/"+mod["source"]] = (source.parent/mod["source"]).read_bytes()
    write_archive(ARCHIVE,files)


def product(z,variant,case,release):
    key = variant+"/"+case+"/"
    def read(path):
        return z.read(key+path)
    manifest = json.loads(read("program.manifest.json"))
    check_build_id(manifest,b"aura:core1-program:build:1\0")
    image = read("program")
    assert digest(image)==manifest["artifactHash"]
    for part,pin in manifest["intermediates"].items():
        assert digest(read("program.build/"+part))==pin
    for part,pin in manifest["sourceFiles"].items():
        leaf = SOURCES[case]+".cj1" if part=="project" else part
        assert digest(read("source/"+leaf))==pin
    env = json.loads(read("program.build/provenance.json"))["environment"]
    assert env["repo"]==git_hashes(BASE if variant=="base" else release,env["repo"])
    listing = read("encode.objdump")
    with TemporaryDirectory() as tmp:
        binary = Path(tmp)/"program"
        binary.write_bytes(image)
        assert listing==disassembly(binary)
    body = json.loads(read("program.build/native-machine.json"))["functions"]["encode"]
    assert body["symbol"]==SYMBOL
    counts = machine(listing,body["size"])
    trace = json.loads(read("program.build/lowering-map.json"))["functions"]["encode"]
    assert trace["frameBytes"]==counts["frameBytes"]
    trials = {}
    for label in (("initial","pair2","pair3") if case=="q1" else ("initial",)):
        stamp = json.loads(read("trial-"+label+".json"))
        assert (stamp["producer"],stamp["case"],stamp["trial"])==(variant,case,label)
        assert stamp["elf"]==stamp["receipt"]["artifactHash"]==manifest["artifactHash"]
        assert stamp["buildID"]==stamp["receipt"]["buildID"]==manifest["buildID"]
        assert stamp["receipt"]["status"]=="Accepted" and not stamp["receipt"]["diagnostics"]
        trials[label] = {k:stamp[k] for k in ("build","verify","nativeVerifyNs")}
    return {"elf":digest(image),"elfBytes":len(image),"buildID":manifest["buildID"],"sourceFiles":manifest["sourceFiles"],
            "manifest":digest(read("program.manifest.json")),"counts":counts,"trace":trace.get("directDestination"),
            "machine":body,"stages":stamp["receipt"]["stages"],"trials":trials}


def audit(release):
    products = {}
    with ZipFile(ARCHIVE) as z:
        sums = verified_entries(z)
        for variant in VARIANTS:
            for case in SOURCES:
                products[variant+"/"+case] = product(z,variant,case,release)
        for case in SOURCES:
            first,second = (products[v+"/"+case] for v in VARIANTS)
            assert first["sourceFiles"]==second["sourceFiles"] and first["trace"] is None and second["trace"]
            for part in ("semantic-plan.json","sir.json","resolved.cj1","structured-runtime.o"):
                assert z.read("base/"+case+"/program.build/"+part)==z.read("candidate/"+case+"/program.build/"+part)
            assert [first["counts"][k]-second["counts"][k] for k in ("wordReads","wordWrites")]==[1,1]
        with ZipFile(ROOT/"evidence/core1/r19-q1-u64-products.zip") as old:
            for leaf in ("program","program.build/structured.o","program.build/structured.s",
                         "program.build/semantic-plan.json","program.build/sir.json"):
                assert old.read("q1-u64/"+leaf)==z.read("base/q1/"+leaf)
    clients,proofs,compat = (load(REPORT/name) for name in CONTROLS)
    for v in VARIANTS:
        for c in SOURCES:
            p = products[v+"/"+c]
            observed = clients["products"][v][c]
            assert (observed["buildID"],observed["elf"])==(p["buildID"],p["elf"])
    assert proofs["status"]=="Accepted" and all(proofs["machine"][v]==products[v+"/q1"]["elf"] for v in VARIANTS)
    assert proofs["machine"]["nativeSpan"]==products["candidate/q1"]["machine"]["directDestination"]
    assert clients["test"]==sha(ROOT/"tests/core1/o3_clients.py")
    assert clients["sourceModule"]==products["candidate/q1"]["sourceFiles"]["group-u64-values.cj1"]
    assert compat["patch"]["baseELF"]==products["candidate/q1"]["elf"]
    assert compat["patch"]["incremental"]["reference"]["identical"] and compat["patch"]["editedProof"] is None
    scripts = sorted((ROOT/"tests/core1").glob("o3_*.py"))
    return {"format":"AURA.O3.Delivery/1","baseline":BASE,"release":release,"archive":ARCHIVE.name,
            "sha256":sha(ARCHIVE),"members":len(sums),"products":products,
            "controls":{name:sha(REPORT/name) for name in CONTROLS},
            "harness":{p.relative_to(ROOT).as_posix():sha(p) for p in scripts}}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",metavar="PRODUCER_COMMIT")
    args = parser.parse_args()
    if args.publish:
        pack()
        write(INDEX,audit(args.publish))
    else:
        assert canonical(load(INDEX))==canonical(audit(load(INDEX)["release"]))
    print("Accepted O3 product archive, compiler origins, measurements and controls")
