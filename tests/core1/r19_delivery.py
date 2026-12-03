"""Verify published R19 bundles and assemble the qualification index."""
import argparse
import json
from functools import lru_cache
from pathlib import Path
from zipfile import ZipFile

from allocation_package import canonical, check, check_build_id, digest
from r16_suite import EVIDENCE, ROOT, load, sha
from r19_products import archive


# Bundle prefix, executable directory, receipt and the corresponding result.
PRODUCTS = (
    ("G01", "g01-products", "physical", "g01", ""),
    ("G04", "fp-products", "fp", "numeric", "products.fp"),
    ("Q1/U64", "q1-u64-products", "q1-u64", "numeric", "products.q1-u64"),
    ("Q1/F64", "q1-f64-products", "q1-f64", "numeric", "products.q1-f64"),
    ("Q2", "q2-products", "q2", "q2", ""),
    ("Q3", "q3-products", "q3", "recursive", ""),
    ("Q4", "q4-products", "q4", "workers", ""),
    ("Q5", "abi", "q5", "abi", "Q5"),
    ("Q6", "q6-products", "q6", "q6", ""),
    ("Q7/old", "modules", "old", "modules", "Q7.old"),
    ("Q7/updated", "modules", "updated", "modules", "Q7.updated"),
    ("Q8", "q8-products", "q8", "ai", ""),
)
ORACLES = {"g01":"r19_listing", "numeric":"r19_numeric", "q2":"r19_linux_io",
           "recursive":"r19_recursive", "workers":"r19_workers", "abi":"r19_abi",
           "q6":"r19_linux_io", "modules":"r19_modules", "ai":"r19_ai",
           "compatibility":"r19_compatibility"}


@lru_cache(maxsize=None)
def source_digest(path):
    return sha(ROOT/path)


def receipt(name):
    path = EVIDENCE/f"r19-{name}.json"
    data = load(path)
    test = Path("tests/core1")/(ORACLES[name]+".py")
    check(data["status"] == "Accepted" and data["test"] == source_digest(test), path)
    return data, {"file":path.name, "sha256":sha(path), "oracle":test.as_posix(), "oracleHash":data["test"]}


def checksums(bundle):
    lines = bundle.read("SHA256SUMS").decode().splitlines()
    entries = [line.split("  ", 1) for line in lines]
    names = [name for _,name in entries]
    check(len(names) == len(set(names)) and sorted(bundle.namelist()) == sorted(["SHA256SUMS",*names]), bundle.filename)
    for h,name in entries:
        check(digest(bundle.read(name)) == "sha256:"+h, name)


def inspect_product(bundle, directory, expected_elf, expected_build):
    prefix = directory+"/program"
    manifest_bytes = bundle.read(prefix+".manifest.json")
    manifest = json.loads(manifest_bytes)
    check_build_id(manifest, b"aura:core1-program:build:1\0")
    elf = bundle.read(prefix)
    check(elf[:7] == b"\x7fELF\x02\x01\x01" and int.from_bytes(elf[18:20],"little") == 62, prefix)
    check(expected_elf == digest(elf) == manifest["artifactHash"] and expected_build == manifest["buildID"], prefix)
    for part,expected in manifest["intermediates"].items():
        check(digest(bundle.read(prefix+".build/"+part)) == expected, prefix+"/"+part)
    sources = manifest["sourceFiles"]
    raw_source = bundle.read(prefix+".build/input-project.cj1")
    resolved = bundle.read(prefix+".build/resolved.cj1")
    check(digest(raw_source) == sources["project"] and digest(resolved) == manifest["sourceHash"], prefix)
    provenance = json.loads(bundle.read(prefix+".build/provenance.json"))
    environment = provenance["environment"]
    for path,expected in environment["repo"].items():
        check(source_digest(path) == expected, f"{bundle.filename}:{path}")
    return {"elfPath":prefix, "elf":expected_elf, "buildID":expected_build,
            "target":manifest["target"], "abi":manifest["abi"], "profile":manifest["requires"],
            "source":prefix+".build/input-project.cj1", "sourceFiles":sources, "manifest":digest(manifest_bytes),
            "compiler":manifest["compiler"], "intermediates":len(manifest["intermediates"]),
            "provenance":manifest["intermediates"]["provenance.json"], "tools":environment["tools"],
            "repoInputs":len(environment["repo"])}


def release():
    tests = {}
    bundles = {}
    products = {}
    for name,pack,directory,run,selector in PRODUCTS:
        path = EVIDENCE/f"r19-{pack}.zip"
        data,tests[run] = receipt(run)
        row = data
        for field in filter(None,selector.split(".")):
            row = row[field]
        pin = row["full"]["buildID"] if name == "G01" else row["buildID"]
        with ZipFile(path) as bundle:
            if path.name not in bundles:
                checksums(bundle)
                bundles[path.name] = sha(path)
            if "archive" in data or "products" in data and run == "g01":
                check(data.get("archive",data.get("products")) == bundles[path.name], path.name)
            product = inspect_product(bundle,directory,row["elf"],pin)
        products[name] = {**product, "archive":path.name, "test":tests[run]["file"], "result":selector or "$"}
    _,tests["compatibility"] = receipt("compatibility")
    baseline = EVIDENCE/"r19-g01-baseline.zip"
    check(sha(baseline) == load(EVIDENCE/"r19-g01.json")["historical"], baseline)
    bundles[baseline.name] = sha(baseline)
    return {"format":"AURA.Core1.R19.Qualification/1","baseline":"642ee6f868bb305e2ccfcf5b8a7e5f218e3852f2",
            "target":"linux-x86_64-sysv","products":products,"archives":bundles,"tests":tests}


def package():
    out = ROOT/"build/core1/r19"
    for case,filename in (("fp","scalar-numbers"),("q1-u64","group-u64"),("q1-f64","group-f64")):
        archive(case,ROOT/"examples/flow"/(filename+".cj1"),out/case/"program")
    archive("q8",out/"q8/source/project.cj1",out/"q8/program")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish",action="store_true",help="package the local Q1/G04/Q8 products and write a verified index")
    args = parser.parse_args()
    if args.publish:
        package()
    result = canonical(release())+b"\n"
    destination = EVIDENCE/"r19-build-manifest.json"
    if args.publish:
        destination.write_bytes(result)
    else:
        check(destination.read_bytes() == result, destination)
    print("Accepted R19 product manifests, evidence, compiler inputs and Linux x86-64 images")
