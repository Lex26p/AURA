"""Seal verified R6 products and rerun each extracted application on one and two Linux workers."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import (CODE, ROOT, UNITS, canonical, check, check_build_id, digest,
                                filename, verify_sources, write_archive)
from concurrency_contracts import CASES, DEFAULT, EXAMPLES, FIXTURES

sys.path.insert(0, str(CODE))
import bootstrap
from task_link import CC_FLAGS, LINK_FLAGS, glue_source

RUNTIME = ROOT / "runtime"
PROGRAM_DOMAIN = b"aura:core1-program:build:1\0"
COMPILER_DOMAIN = b"aura:core1-compiler:build:1\0"
HOST_LIBS = {"crt1.o", "crti.o", "crtn.o", "crtbeginT.o", "crtend.o",
             "libc.a", "libgcc.a", "libgcc_eh.a", "libpthread.a"}


def read(path):
    return json.loads(path.read_bytes())


def verify_w5(manifest):
    check(manifest["buildID"] == bootstrap.unit_build_id(manifest) and
          manifest["validationID"] == bootstrap.unit_validation_id(manifest), "W5 identity")


def compiler_files(image):
    raw = Path(str(image) + ".manifest.json").read_bytes()
    m = json.loads(raw)
    files = {"compiler/core1c": image.read_bytes(), "compiler/core1c.manifest.json": raw}
    check(m["artifactHash"] == digest(files["compiler/core1c"]) and
          m["compilerVersion"] == "R6/1" and m["bootstrap"] == bootstrap.compiler_release(bootstrap.STAGE2),
          "compiler and Core0 Stage 2")
    check_build_id(m, COMPILER_DOMAIN)
    check(set(m["inputs"]) == {p.name for p in bootstrap.sources()}, "compiler sources")
    verify_sources([CODE], m["inputs"])
    with ZipFile(bootstrap.R5_PACKAGE) as z:
        previous_raw = z.read("compiler/core1c.manifest.json")
        previous = json.loads(previous_raw)
        check(previous_raw == bootstrap.R5_MANIFEST.read_bytes() and
              digest(z.read("compiler/core1c")) == previous["artifactHash"], "accepted R5 binary")
    check_build_id(previous, COMPILER_DOMAIN)
    check(m["producer"] == {"compilerVersion": "R5/1", "artifactHash": previous["artifactHash"],
          "buildID": bootstrap.R5_BUILD, "hostArchive": bootstrap.R5_HOST_SHA,
          "releasePackage": bootstrap.R5_PACKAGE_SHA} and previous["buildID"] == bootstrap.R5_BUILD and
          digest(bootstrap.R5_HOST.read_bytes()) == bootstrap.R5_HOST_SHA and
          digest(bootstrap.R5_PACKAGE.read_bytes()) == bootstrap.R5_PACKAGE_SHA, "R5 package and host")
    cc = Path(shutil.which("cc")).resolve(strict=True)
    check(digest(cc.read_bytes()) == m["transportCompiler"]["sha256"], "compiler transport tool")
    directory = Path(str(image) + ".build")
    receipts = m["unitReceipts"]
    check(set(receipts) == set(UNITS) | {"tasks"}, "compiler unit set")
    for name, source in UNITS.items():
        w5_raw = (directory / (name + ".manifest.json")).read_bytes()
        verdict_raw = (directory / (name + ".validation.json")).read_bytes()
        w5, verdict, receipt = json.loads(w5_raw), json.loads(verdict_raw), receipts[name]
        verify_w5(w5)
        check(receipt["source"] == source and receipt["sourceHash"] == m["inputs"][source] and
              receipt["object"] == previous["unitReceipts"][name]["object"] and
              receipt["object"] in w5["objects"].values() and receipt["w5Manifest"] == digest(w5_raw),
              "inherited R5 implementation: " + name)
        check(verdict["compiler"] == w5["components"]["stage2"] == m["bootstrap"] and
              w5["buildID"] == receipt["buildID"] == verdict["buildID"] and
              w5["validationID"] == receipt["validationID"] == verdict["validationID"] and
              w5["artifactHash"] == verdict["artifactHash"] and verdict["status"] == "Accepted" and
              not verdict["reused"] and not verdict["diagnostics"] and
              verdict["stages"] == receipt["stages"] and all(v == "Accepted" for v in verdict["stages"].values()),
              "Stage 2 validation: " + name)
        files["compiler/bootstrap/" + name + ".manifest.json"] = w5_raw
        files["compiler/bootstrap/" + name + ".validation.json"] = verdict_raw
    task = receipts["tasks"]
    for file in ("tasks.manifest.json", "tasks.validation.json", "tasks.backend.json", "tasks.sir"):
        files["compiler/bootstrap/" + file] = (directory / file).read_bytes()
    policy_raw = files["compiler/bootstrap/tasks.manifest.json"]
    policy = json.loads(policy_raw)
    backend = read(directory / "tasks.backend.json")
    verdict = read(directory / "tasks.validation.json")
    check_build_id(policy, PROGRAM_DOMAIN)
    verify_w5(backend)
    check(policy["compiler"]["buildID"] == task["producerBuildID"] == previous["buildID"] and
          policy["compiler"]["artifactHash"] == previous["artifactHash"] and
          task["source"] == bootstrap.POLICY.name and task["sourceHash"] == m["inputs"][task["source"]] and
          policy["sourceHash"] == digest(canonical(read(bootstrap.POLICY))) and
          digest(policy_raw) == task["r5ProgramManifest"] and
          policy["buildID"] == task["r5ProgramBuildID"] == verdict["buildID"] and
          verdict["status"] == "Accepted" and verdict["published"] and not verdict["diagnostics"] and
          verdict["artifactHash"] == policy["artifactHash"] == backend["artifactHash"] and
          backend["buildID"] == policy["backend"]["buildID"] == task["backendBuildID"] and
          backend["validationID"] == policy["backend"]["validationID"] and
          task["object"] in backend["objects"].values() and
          digest((directory / "tasks.sir").read_bytes()) == policy["intermediates"]["module.sir"],
          "R5-generated tasks unit")
    with ZipFile(bootstrap.R5_HOST) as host:
        for name, expected in policy["hostSources"].items():
            matches = [p for p in host.namelist() if Path(p).name == filename(name)]
            check(len(matches) == 1 and digest(host.read(matches[0])) == expected, "R5 host: " + name)
    return files, m


def accepted_rows(report, compiler):
    cases = report["cases"]
    rows = {r["id"]: r for r in cases}
    required = set(EXAMPLES) | set(FIXTURES) | {r["id"] for r in read(CASES / "negative.json")}
    check(report["format"] == "AURA.Core1.ConcurrencyContracts/1" and report["pass"] is True and
          report["compiler"] == compiler["artifactHash"] and len(rows) == len(cases) and
          required <= rows.keys() and all(row["pass"] is True for row in rows.values()),
          "complete successful R6 acceptance report")
    native, historical = report["native"], report["historical"]
    check(native.get("status") == "Accepted" or native.get("pass") is True, "native runtime evidence")
    if isinstance(historical, list):
        check(len(historical) >= 4 and all(row["pass"] is True for row in historical), "historical compatibility")
    else:
        check(historical.get("pass") is True or historical.get("status") == "Accepted", "historical compatibility")
    return rows


def compile_object(source, target):
    # The flags and source list are checked separately against the receipt.
    subprocess.run(["cc", *CC_FLAGS, "-I", RUNTIME, "-c", source, "-o", target],
                   check=True, timeout=60, capture_output=True)
    return digest(target.read_bytes())


def verify_host(link):
    check(set(link["hostedInputs"]) == HOST_LIBS and set(link["tools"]) == {"cc", "nm", "ld"}, "hosted inputs")
    for name, tool in link["tools"].items():
        path = Path(shutil.which(name)).resolve(strict=True)
        version = subprocess.check_output([path, "--version"], text=True).splitlines()[0]
        check(digest(path.read_bytes()) == tool["hash"] and version == tool["version"], "tool: " + name)
    for name, expected in link["hostedInputs"].items():
        path = Path(subprocess.check_output(["cc", "-print-file-name=" + name], text=True).strip())
        check(path.is_absolute() and digest(path.read_bytes()) == expected, "hosted archive/CRT: " + name)


def program_files(name, products, row, compiler, work, runtime_hash):
    image = (products / name).read_bytes()
    source = (ROOT / "examples/concurrency" / (name + ".cj1")).read_bytes()
    ir = products / (name + ".build")
    raw = (products / (name + ".manifest.json")).read_bytes()
    m = json.loads(raw)
    prefix = "examples/" + name + "/"
    files = {prefix + "program": image, prefix + "source.cj1": source, prefix + "manifest.json": raw}
    check_build_id(m, PROGRAM_DOMAIN)
    check(row["published"] and row["status"] == "Accepted" and digest(source) == row["sourceHash"] and
          digest(canonical(json.loads(source))) == m["sourceHash"] and digest(image) == m["artifactHash"] == row["elf"] and
          m["buildID"] == row["buildID"] and m["bootstrap"] == compiler["bootstrap"] and
          m["compiler"] == {k: compiler[k] for k in ("buildID", "artifactHash", "compilerVersion", "implementationProfile")}
          and m["concurrency"]["producer"] == compiler["producer"], name + " identity")
    verify_sources([CODE, ROOT / "tools", ROOT / "manifests"], m["hostSources"])
    check({"task_semantic.py", "task_carrier.py", "task_link.py"} <= m["hostSources"].keys() and
          m["catalogHashes"].keys() == m["catalogs"].keys(), name + " sources and catalogs")
    verify_sources([ROOT / "catalog"], {filename(k) + ".json": v for k, v in m["catalogHashes"].items()})
    for part, expected in m["intermediates"].items():
        data = (ir / filename(part)).read_bytes()
        check(digest(data) == expected, name + "/" + part)
        files[prefix + "ir/" + part] = data
    backend = read(ir / "backend.manifest.json")
    verify_w5(backend)
    link = read(ir / "runtime-link.json")
    check(link["format"] == "AURA.Core1.TaskLink/1" and link == m["allocation"]["runtimeLink"] and
          m["concurrency"]["runtimeLink"] == row["receipt"] == m["intermediates"]["runtime-link.json"] and
          link["carrierBuildID"] == backend["buildID"] == m["backend"]["buildID"] and
          link["carrierELF"] == backend["artifactHash"] == m["allocation"]["backendImage"] and
          link["objectHashes"] == backend["objects"] and link["artifactHash"] == row["elf"] and
          link["runtimeObject"] == row["runtimeObject"] == runtime_hash and
          link["ccFlags"] == CC_FLAGS and link["ldFlags"] == LINK_FLAGS, name + " runtime receipt")
    check(set(link["sources"]) == {"concurrency.c", "concurrency.h", "allocation.c", "allocation.h"},
          name + " runtime sources")
    verify_sources([RUNTIME], link["sources"])
    glue = work / "task-dispatch.c"
    glue.write_bytes(glue_source(json.loads(source), read(ir / "module.sir")))
    check(digest(glue.read_bytes()) == link["dispatchSource"] and
          compile_object(glue, work / "dispatch.o") == link["dispatchObject"], name + " dispatch object")
    verify_host(link)
    return files


def rerun(archive, dest, files, rows):
    with ZipFile(archive) as z:
        check(len(z.infolist()) == len(files) + 1 and set(z.namelist()) == files.keys() | {"SHA256SUMS"}, "package entries")
        for info in z.infolist():
            target = dest / info.filename
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = z.read(info)
            if info.filename != "SHA256SUMS":
                check(raw == files[info.filename], info.filename)
            target.write_bytes(raw)
            target.chmod((info.external_attr >> 16) & 0o777)
    subprocess.run(["sha256sum", "--quiet", "-c", "SHA256SUMS"], cwd=dest, check=True, timeout=30)
    version = subprocess.check_output([dest / "compiler/core1c", "--version"], text=True, timeout=10).strip()
    check(version == "AURA Core1 Compiler R6/1; producer Core1 R5/1", "extracted compiler")
    exits = {}
    for name, expected in EXAMPLES.items():
        observed = []
        for workers in (1, 2):
            proc = subprocess.run([dest / "examples" / name / "program"], env={**os.environ, "AURA_WORKERS": str(workers)},
                                  capture_output=True, timeout=15)
            observed.append({"workers": workers, "exit": proc.returncode, "stdoutHex": proc.stdout.hex(),
                             "stderrHex": proc.stderr.hex()})
            check(proc.returncode == expected and not proc.stdout and not proc.stderr, name + " extracted program")
        check(observed == rows[name]["runs"], name + " report replay")
        exits[name] = [row["exit"] for row in observed]
    return exits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=DEFAULT / "compiler/core1c")
    parser.add_argument("--products", type=Path, default=DEFAULT / "acceptance")
    parser.add_argument("--report", type=Path, default=ROOT / "evidence/core1/r6-contracts.json")
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/core1/r6-products.zip")
    args = parser.parse_args()
    report = read(args.report)
    check(report.get("pass") is True, "rejected or incomplete acceptance")
    files, compiler = compiler_files(args.compiler)
    rows = accepted_rows(report, compiler)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=args.output.parent) as scratch, TemporaryDirectory() as verify:
        work = Path(scratch)
        runtime_hash = compile_object(RUNTIME / "concurrency.c", work / "runtime.o")
        for name in EXAMPLES:
            files.update(program_files(name, args.products, rows[name], compiler, work, runtime_hash))
        archive, manifest = work / "products.zip", work / "compiler.json"
        write_archive(archive, files)
        exits = rerun(archive, Path(verify), files, rows)
        manifest.write_bytes(files["compiler/core1c.manifest.json"])
        # The ZIP includes its own producer manifest. Keep both regular Git
        # artifacts unchanged until extracted images and their receipts pass.
        directory = os.open(args.output.parent, os.O_RDONLY)
        sidecar = args.output.with_name("r6-compiler.manifest.json")
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            if sidecar.exists():
                shutil.copyfile(sidecar, work / "previous.json")
            os.replace(manifest, sidecar)
            try:
                os.replace(archive, args.output)
            except OSError:
                if (work / "previous.json").exists():
                    os.replace(work / "previous.json", sidecar)
                else:
                    sidecar.unlink()
                raise
        finally:
            os.close(directory)
    print(json.dumps({"status": "Accepted", "zip": digest(args.output.read_bytes()),
                      "compiler": compiler["artifactHash"], "exits": exits}, sort_keys=True))


if __name__ == "__main__":
    main()
