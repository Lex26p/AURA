"""Build or qualify the W8.2 external worker from the retained public RC1 build."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from w5 import elf

SOURCE = HERE / "uint-token.cj1"
FUNCTION = ["cj1UIntToken", "token", "parse"]
DEPLOY = "evidence/bootstrap/w8.2"
CONTRACT = "AURA.CJ1.UIntToken/1"
FRONTEND = "tests/cj1.py"
FIXTURE = "fixtures/migration/cj1-uint-token-v1.json"


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def hash_file(path):
    return digest(path.read_bytes())


def load(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def public(stage, target):
    result = subprocess.run(["sh", "./aura-core0", stage, str(SOURCE), "--output", str(target)],
                            cwd=ROOT, stdout=subprocess.PIPE, check=False)
    check(result.returncode == 0, result.stdout.decode(errors="replace"))
    report = json.loads(result.stdout)
    check(report["status"] == "Accepted" and report["observed"] == {
        "exitCode": 42, "stdoutHex": "", "stderrHex": "", "packetsHex": []}, report)


def select_function(output):
    folder = output / "hosted.build"
    m = load(output / "hosted.manifest.json")
    hosted = load(output / "hosted.w7.json")
    check(hosted["w6"]["status"] == "Accepted" and hosted["status"] == "Accepted", "W6/W7 admission")
    check(hosted["selectedSourceHash"] == hash_file(SOURCE) and
          hosted["manifestHash"] == hash_file(output / "hosted.manifest.json") and
          hosted["artifactHash"] == m["artifactHash"] == hash_file(output / "hosted"), "RC1 snapshot")

    def retained(name):
        data = (folder / name).read_bytes()
        check(digest(data) == m["intermediates"][name], "retained input changed: " + name)
        return data

    mir, oir = (json.loads(retained("module." + layer)) for layer in ("mir", "oir"))
    fn, = [f for f in mir["functions"] if f["id"] == FUNCTION]
    symbol = fn["symbol"]
    check(re.fullmatch(r"aura_f_[0-9a-f_]+", symbol) and mir["symbols"][symbol]["source"] == FUNCTION,
          "qualified symbol")
    sig = fn["signature"]
    result_type = {"nominal": dict(zip(("project", "module", "def"), FUNCTION[:2] + ["Result"]))}
    check([p["type"] for p in sig["parameters"]] == [{"array": 10, "element": "U8"}, "U8"] and
          sig["result"] == result_type and not fn["effects"]["total"] and not fn["effects"]["callees"],
          "public token signature/effects")
    abi = fn["plan"]["abi"]
    check(abi["result"] == "hidden" and not abi["stackBytes"] and
          [a["reg"] for a in abi["arguments"]] == ["rsi", "rdx"], "Linux x86-64 call boundary")
    record, = [t for t in oir["types"] if t["key"] == FUNCTION[:2] + ["Result"]]
    check(record["kind"] == "record" and (record["size"], record["align"]) == (8, 4) and
          record["fields"] == [{"id":"tag","type":"U8"}, {"id":"value","type":"U32"}], "result ABI")
    unit, = [unit + ".o" for unit, module in m["units"].items() if module == FUNCTION[:2]]
    obj = retained(unit)
    check(digest(obj) == m["objects"][unit], "retained ET_REL identity")
    check(elf.File(obj, 1).by_name[symbol].kind == 2, "ET_REL definition")
    (output / "token.o").write_bytes(obj)
    return m, hosted, symbol, unit


def host_link(output, symbol):
    commands = []
    env = {**os.environ, "LC_ALL":"C", "SOURCE_DATE_EPOCH":"0"}

    def run(command):
        commands.append(command)
        return subprocess.run(command, cwd=output, env=env, stdout=subprocess.PIPE, check=True).stdout

    for name in ("abi.h", "linux-io.s", "worker.c", "abi-probe.c"):
        shutil.copyfile(HERE / name, output / name)
    shutil.copyfile(ROOT / "w5/core0.ld", output / "core0.ld")
    define = "-DAURA_PARSE=" + symbol
    run(["as", "--64", "--fatal-warnings", "-o", "linux-io.o", "linux-io.s"])
    run(["gcc", "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror", "-march=x86-64",
         "-ffreestanding", "-fno-pie", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
         "-fcf-protection=none", "-fno-ident", "-fno-merge-constants", "-falign-functions=1",
         define, "-c", "worker.c", "-o", "host-raw.o"])
    # The strict frozen linker verifier permits only input-object basenames as STT_FILE labels.
    # Remove just GCC's optional .file metadata from the host object; token.o stays byte-exact.
    run(["objcopy", "--strip-symbol=worker.c", "host-raw.o", "worker-host.o"])
    inputs = ["linux-io.o", "worker-host.o", "token.o"]
    run(["ld", "-m", "elf_x86_64", "-static", "-nostdlib", "--no-undefined", "--fatal-warnings",
         "--build-id=none", "--discard-none", "-z", "noexecstack", "-z", "max-page-size=4096",
         "-T", "core0.ld", "-Map=worker.map", "-o", "worker", *inputs])
    image = (output / "worker").read_bytes()
    proof = elf.verify_link(image, {n:(output / n).read_bytes() for n in inputs}, "worker_main")
    call, = [r for r in proof["relocations"] if r["symbol"] == symbol]
    check(call["object"] == "worker-host.o", "production direct call to the qualified function")
    linked = elf.File(image, 2)
    section, = [s for s in proof["sections"] if s["object"] == "token.o" and s["section"] == ".text"]
    link_map = (output / "worker.map").read_text(encoding="ascii")
    mapping = re.search(r"^\s+\.text\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+token\.o\s*$", link_map, re.M)
    check(mapping and tuple(int(n, 16) for n in mapping.groups()) == (section["address"], section["size"]),
          "independent ELF check disagrees with linker map")

    run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-no-pie", define,
         "abi-probe.c", "token.o", "-o", "abi-probe"])
    abi = json.loads(run(["./abi-probe"]))
    samples = sorted(abi["samplesNsPerCall"])
    abi.update(input="4294967295", objectHash=hash_file(output / "token.o"),
               medianNs=statistics.median(samples), p95Ns=samples[math.ceil(0.95 * len(samples)) - 1])
    write(output / "abi.json", abi)
    proof.update(segments=linked.segments, componentCall=call, componentSymbol=symbol)
    write(output / "link-proof.json", proof)
    tools = {}
    for tool in ("gcc", "as", "ld", "objcopy"):
        exe = Path(shutil.which(tool)).resolve()
        tools[tool] = {"path":str(exe), "sha256":hash_file(exe),
                       "version":run([tool, "--version"]).decode().splitlines()[0]}
    return proof, commands, tools


def qualify(output):
    m, official, symbol, unit = select_function(output)
    proof, commands, tools = host_link(output, symbol)
    response = subprocess.run([str(output / "worker")], input=bytes.fromhex(
        "4138525101010a0034323934393637323935"), capture_output=True, timeout=5)
    check((response.returncode, response.stdout.hex(), response.stderr) ==
          (0, "4138525301010000ffffffff", b""), "linked worker syscall observation")
    sources = {str(f.relative_to(ROOT)):hash_file(f) for f in
               [SOURCE, HERE/"abi.h", HERE/"linux-io.s", HERE/"worker.c", HERE/"abi-probe.c",
                HERE/"build.py", ROOT/"w5/core0.ld", ROOT/"w5/elf.py", ROOT/FRONTEND, ROOT/FIXTURE]}
    qualification = {
        "format":"AURA.W8.2.HostQualification/1", "status":"Accepted",
        "scope":"W6/W7 hosted build, full ET_REL to static worker link, direct ABI canaries and one native max-U32 frame",
        "componentID":"cj1-uint-token", "protocol":CONTRACT, "revision":m["revision"],
        "sources":sources, "worker":hash_file(output/"worker"), "tokenObject":hash_file(output/"token.o"),
        "hostedValidationID":official["validationID"], "hostedELF":official["artifactHash"],
        "hostedStatus":official["status"], "hostedExit":official["observed"]["exitCode"],
        "w6ValidationID":official["w6"]["validationID"], "w7Stages":official["stages"],
        "buildManifestHash":hash_file(output/"hosted.manifest.json"), "buildID":m["buildID"],
        "linkProof":hash_file(output/"link-proof.json"), "linkMap":hash_file(output/"worker.map"),
        "abiProbe":hash_file(output/"abi.json"), "workerResponseHex":response.stdout.hex(),
        "workerExit":response.returncode, "workerStderrHex":response.stderr.hex(),
    }
    payload = json.dumps(qualification, sort_keys=True, separators=(",", ":")).encode()
    qualification["validationID"] = digest(b"aura:w8.2:host-qualification:1\0" + payload)
    write(output/"qualification.json", qualification)
    manifest = {
        "ComponentID":"cj1-uint-token", "ComponentVersion":"1", "ProtocolVersion":1, "Contract":CONTRACT,
        "ProjectID":FUNCTION[0], "ModuleID":FUNCTION[1], "DefID":FUNCTION[2], "SourceRevision":m["revision"],
        "SnapshotRoot":m["root"], "SourceHashes":sources, "BootstrapFunction":FRONTEND+"#integer",
        "Core0Profile":official["profile"], "CompilerFreezeID":load(ROOT/"w7/results/freeze.json")["freezeID"],
        "BuildID":m["buildID"], "BuildManifestHash":qualification["buildManifestHash"],
        "SIRHash":m["sirHash"], "OIRHash":m["oirHash"], "MIRHash":m["mirHash"], "ObjectHash":qualification["tokenObject"],
        "ELFHash":qualification["worker"], "HostedELFHash":official["artifactHash"], "QualifiedUnit":unit,
        "TargetProfile":m["targetProfile"], "ABIProfile":m["abi"], "NativeSymbol":symbol,
        "LinkInputs":proof["objects"], "LinkMapHash":qualification["linkMap"], "HostCommands":commands, "HostTools":tools,
        "ValidationID":qualification["validationID"], "HostedValidationID":official["validationID"],
        "MigrationStatus":"AURABuilt", "ActiveImplementation":"bootstrap", "WorkerPath":DEPLOY+"/worker",
        "ObjectPath":DEPLOY+"/token.o", "QualificationPath":DEPLOY+"/qualification.json",
    }
    write(output/"component.json", manifest)
    print(json.dumps({k:manifest[k] for k in ("ObjectHash","ELFHash","BuildID","ValidationID")}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="fresh temporary build directory")
    parser.add_argument("--retained", action="store_true",
                        help="validate and use an existing RC1 build named hosted in the output directory")
    args = parser.parse_args()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=True)
    if args.retained:
        check(not (output/"worker").exists(), "existing worker in retained build")
    else:
        check(not any(output.iterdir()), "choose an empty build directory")
        public("build", output/"hosted")
    public("validate", output/"hosted")
    qualify(output)


if __name__ == "__main__":
    main()
