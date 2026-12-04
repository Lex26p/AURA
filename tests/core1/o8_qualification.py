"""Check the original R19/O2–O7 releases and seal the O8 qualification receipts."""
import argparse
from difflib import SequenceMatcher
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import gettempdir
from unittest.mock import patch
from zipfile import ZipFile

from allocation_package import canonical, check, check_build_id, digest
from o6_delivery import git_sources
import r19_delivery
from r16_suite import EVIDENCE, ROOT, load, sha


R19 = "e6276281428144145a23aea98d37b99aa4fdf428"
O7 = "d82b75bd0c8c652c6b29f5a72e852c2458c00f82"
RELEASES = {2: "ad0f1fa8a56184c60fd3b579e961174a56a8d868", 3: "c82f9280da5d53a07df015d9520f0303a8095f47",
            4: "0364d1cc160c3415df827ab0d169978e5ae27334", 5: "3b5b941e8a1b80082f49373e765c8ee4aa7c0248",
            6: "a43a61833c7acbc63077418c9afd54081ed27c85", 7: O7}
DEST = ROOT/"evidence/optimization"
INPUTS = DEST/"o8-inputs.json"
MANIFEST = DEST/"o8-build-manifest.json"
RECEIPTS = ("compiler", "runtime", "interface", "abi", "modules", "generics", "distribution")


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def git_pins(rev, paths):
    expected = {p.relative_to(ROOT).as_posix(): sha(p) for p in paths}
    check(expected == git_sources(rev, expected), "Git inputs at " + rev)
    return expected


def original_release():
    index = load(EVIDENCE/"r19-build-manifest.json")
    historical = {item["oracle"] for item in index["tests"].values()}
    sizes = {}
    for name, row in index["products"].items():
        with ZipFile(EVIDENCE/row["archive"]) as bundle:
            sizes[name] = bundle.getinfo(row["elfPath"]).file_size
            provenance = json.loads(bundle.read(row["elfPath"] + ".build/provenance.json"))
            historical.update(provenance["environment"]["repo"])
    pins = git_sources(R19, historical)
    # The original verifier compares producer file hashes with its local checkout.
    # Historical producer bytes must be read from the R19 Git tree.
    with patch.object(r19_delivery, "source_digest", lambda path: pins[str(path)]):
        check(r19_delivery.release() == index, "R19 manifests, images and producer")
    refs = [EVIDENCE/"r19-build-manifest.json", EVIDENCE/"R19_ACCEPTANCE.md"]
    refs.extend(EVIDENCE/t["file"] for t in index["tests"].values())
    return {"pins": git_pins(R19, refs), "archives": index["archives"], "producerFiles": len(pins),
            "products": {name: {**{k: row[k] for k in ("archive", "elfPath", "elf", "buildID", "manifest",
                                                      "provenance", "profile", "abi")}, "bytes": sizes[name]}
                         for name, row in index["products"].items()}}


def archive_pins(stage, m):
    if stage == 2:
        return {m["archive"]["name"]: m["archive"]["sha256"]}
    if stage == 3:
        return {m["archive"]: m["sha256"]}
    if stage == 4:
        return {m["archive"]["name"]: m["archive"]["hash"]}
    if stage in (5, 6):
        return {f"o{stage}-products.zip": m["archive"]}
    return {name: row["sha256"] for name, row in m["archives"].items()}


def stages():
    results = {}
    previous = R19
    for stage, rev in RELEASES.items():
        subprocess.run(["git", "merge-base", "--is-ancestor", previous, rev], cwd=ROOT, check=True)
        m = load(DEST/f"o{stage}-build-manifest.json")
        paths = sorted(DEST.glob(f"o{stage}-*.json")) + [DEST/f"O{stage}_ACCEPTANCE.md"]
        if stage == 2:
            for name, pin in m["observations"].items():
                check(sha(DEST/"o2"/(name + ".json")) == pin, name)
        archives = archive_pins(stage, m)
        for name, pin in archives.items():
            path = DEST/name
            check(sha(path) == pin, name)
            with ZipFile(path) as bundle:
                r19_delivery.checksums(bundle)
        results[f"O{stage}"] = {"revision": rev, "files": git_pins(rev, paths), "archives": archives}
        previous = rev
    return results


def direct_destination():
    cases = {"Q1/U64": ("r19-q1-u64-products.zip", "q1-u64", "o3-products.zip", "candidate/q1"),
             "Q8": ("r19-q8-products.zip", "q8", "o6-products.zip", "candidate/edited")}
    results = {}
    for label, (old_file, old_dir, new_file, new_dir) in cases.items():
        with ZipFile(EVIDENCE/old_file) as old, ZipFile(DEST/new_file) as new:
            def read_pair(name):
                return [z.read(folder + "/" + name) for z, folder in ((old, old_dir), (new, new_dir))]
            sources = read_pair("program.build/resolved.cj1")
            check(sources[0] == sources[1], label + " resolved source")
            before, after = [s.decode().splitlines() for s in read_pair("program.build/structured.s")]
            edits = [{"before": before[i:j], "after": after[k:l], "oldLine": i + 1}
                     for tag, i, j, k, l in SequenceMatcher(None, before, after, autojunk=False).get_opcodes()
                     if tag != "equal"]
            plans = [json.loads(raw)["functions"] for raw in read_pair("program.build/native-machine.json")]
            left, right = plans
            check(left.keys() == right.keys(), label + " definition set")
            sizes = {k: [left[k]["size"], right[k]["size"]] for k in left if left[k]["size"] != right[k]["size"]}
            check(sizes == {"encode": [65, 51]}, label + " machine bodies")
            check(len(edits) == 2 and edits[0]["before"] == ["subq $32,%rsp"] and edits[0]["after"] == ["subq $16,%rsp"]
                  and len(edits[1]["before"]) == 4 and not edits[1]["after"], label + " emitted assembly")
            elfs = read_pair("program")
            results[label] = {"edits": edits, "functionSizeChanges": sizes, "resolvedSource": digest(sources[0]),
                              "elf": [digest(elf) for elf in elfs], "fileBytes": list(map(len, elfs))}
    check(results["Q1/U64"]["edits"] == results["Q8"]["edits"], "same O3 instruction change")
    return results


def history():
    subprocess.run(["git", "merge-base", "--is-ancestor", O7, "HEAD"], check=True, cwd=ROOT)
    subprocess.run(["git", "diff", "--exit-code", "--quiet", O7, "--", "native", "runtime", "catalog",
                    "schemas", "spec", "aura", "aura-ai", "examples", "evidence/core1"], check=True, cwd=ROOT)
    materials = [EVIDENCE/f"R{i}_ACCEPTANCE.md" for i in (16, 17)]
    materials.extend(EVIDENCE/f"r{i}-build-manifest.json" for i in (16, 17))
    materials.extend(ROOT/"research/optimization"/name for name in
                     ("README.md", "measurement-methodology.md", "optimization-roadmap.md", "optimization-priority-matrix.md"))
    return {"r19Revision": R19, "finalProducer": O7, "r19": original_release(), "stages": stages(),
            "references": git_pins(O7, materials), "changedELFExplanation": direct_destination()}


def environment():
    tools = {}
    for name in ("as", "ld", "gcc", "readelf", "objdump", "strip", "gdb"):
        path = Path(shutil.which(name)).resolve(strict=True)
        tools[name] = {"path": str(path), "sha256": sha(path), "version": command(path, "--version").splitlines()[0]}
    cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
               if line.startswith("model name"))
    return {"platform": platform.freedesktop_os_release()["PRETTY_NAME"], "kernel": platform.release(),
            "arch": platform.machine(), "cpu": cpu, "affinity": sorted(os.sched_getaffinity(0)),
            "libc": command("getconf", "GNU_LIBC_VERSION"), "python": sys.version.split()[0], "tools": tools,
            "filesystems": {label: command("findmnt", "-T", path, "-n", "-o", "FSTYPE")
                            for label, path in (("checkout", ROOT), ("temporary", gettempdir()))}}


def final_products(facts):
    historical = facts["r19"]["products"]
    compiler_report = load(DEST/"o8-compiler.json")
    check(compiler_report["format"] == "AURA.O8.Compiler/1" and compiler_report["finalRevision"] == O7,
          "compiler receipt")
    compiler = compiler_report["controls"]
    runtime = load(DEST/"o8-runtime.json")
    check(runtime["format"] == "AURA.O8.Runtime/1" and (runtime["baseline"], runtime["final"]) == (R19, O7),
          "runtime receipt")
    interface = load(DEST/"o8-interface.json")
    check(interface["format"] == "AURA.O8.Q8/1" and interface["qualifiedCompiler"] == O7 and
          interface["test"] == sha(ROOT/"tests/core1/o8_interface.py"), "interface receipt")
    edited = interface["current"]
    clients = {}
    for case in ("distribution", "modules", "abi", "generics"):
        receipt = load(DEST/f"o8-{case}.json")
        check(receipt["case"] == case and receipt["test"] == sha(ROOT/"tests/core1/o8_clients.py"), case)
        clients[case] = receipt["result"]
    dist = clients["distribution"]
    check(dist["parent"] == load(DEST/"o7-build-manifest.json")["distribution"], "O7 child and parent")
    rows = {}

    def add(label, image, build_id, verified):
        old = historical[label]
        expected = facts["changedELFExplanation"].get(label, {}).get("elf", [old["elf"], old["elf"]])
        check([old["elf"], image] == expected and verified == "Accepted", label + " qualification")
        rows[label] = {"r19ELF": old["elf"], "elf": image, "verifiedBuildID": build_id,
                       "r19BuildID": old["buildID"], "r19Archive": old["archive"], "verify": verified}

    for label, key in (("Q1/U64", "q1-u64"), ("Q1/F64", "q1-f64"), ("G04", "fp")):
        v = compiler[key]["verified"]
        add(label, v["artifactHash"], v["buildID"], v["status"])
    q2 = runtime["Q2"]
    add("Q2", q2["elf"], q2["buildID"], q2["R16"])
    check(runtime["scheduler"]["Q4ELF"] == dist["parent"]["parentELF"], "Q4 runtime and distribution parent")
    add("Q4", dist["parent"]["parentELF"], dist["parent"]["parentBuildID"], dist["status"])
    controls = {**clients["modules"], "Q3": clients["generics"], "Q5": clients["abi"]}
    for label, row in controls.items():
        add(label, row["elf"], row["buildID"], row["status"])
    verified = edited["r16ThroughR17"]
    check(edited["writes"] == 1 and edited["race"] == "RevisionConflict" and edited["clean"]["identical"] and
          verified["status"] == edited["status"] == "Accepted" and verified["buildID"] == edited["acceptedPatch"] and
          verified["artifactHash"] == edited["clean"]["elf"] == edited["editedELF"], "R17 Q8")
    add("Q8", edited["editedELF"], edited["acceptedPatch"], edited["status"])
    # The exact final bytes already ship here; no duplicate binary archive is necessary.
    locations = {"Q1/U64": (DEST/"o3-products.zip", "candidate/q1/program"),
                 "Q8": (DEST/"o6-products.zip", "candidate/edited/program"),
                 "Q4": (ROOT/dist["parent"]["parentArchive"], "q4/program")}
    for name, row in rows.items():
        archive, member = locations.get(name, (EVIDENCE/row["r19Archive"], historical[name]["elfPath"]))
        with ZipFile(archive) as bundle:
            raw = bundle.read(member)
            receipt_bytes = bundle.read(member + ".manifest.json")
            receipt = json.loads(receipt_bytes)
            check_build_id(receipt, b"aura:core1-program:build:1\0")
            check(digest(raw) == receipt["artifactHash"] == row["elf"], name + " preserved final ELF")
            row.update(archive=archive.relative_to(ROOT).as_posix(), member=member, bytes=len(raw),
                       archiveBuildID=receipt["buildID"], archiveManifest=digest(receipt_bytes))
    return rows


def seal(facts):
    archived = load(INPUTS)
    check(archived["history"] == facts, "historical evidence")
    files = [DEST/("o8-" + part + ".json") for part in RECEIPTS] + [INPUTS]
    files += sorted((ROOT/"tests/core1").glob("o8_*.py"))
    check(all(p.is_file() for p in files), "complete O8 evidence")
    return {"format": "AURA.Core1.O8.Qualification/1", "r19": R19, "finalProducer": O7,
            "target": "linux-x86_64-sysv", "comparedProducts": final_products(facts),
            "q4Distribution": load(DEST/"o8-distribution.json")["result"]["parent"],
            "distributionArchive": "evidence/optimization/o7-q4-distribution.zip",
            "inputsAndChecks": {p.relative_to(ROOT).as_posix(): sha(p) for p in files}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--baseline", action="store_true")
    group.add_argument("--seal", action="store_true")
    args = parser.parse_args()
    facts = history()
    if args.baseline:
        INPUTS.write_bytes(canonical({"history": facts, "host": environment()}) + b"\n")
    elif args.seal:
        MANIFEST.write_bytes(canonical(seal(facts)) + b"\n")
    else:
        check(load(MANIFEST) == seal(facts), "published O8 manifest")
    print("Verified R19 producer and products, stage archives O2–O7 and qualified source history.", flush=True)
