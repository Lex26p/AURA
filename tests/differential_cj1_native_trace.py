"""Observe the checked digit loop in the released UIntToken ELF with the installed GDB."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import migration_contract as wire
from cj1_validation_identity import ROOT, TARGET, sha, verified_worker
from w5.elf import File

RELEASE = ROOT / "evidence/bootstrap/w8.2"
# The operand/register assertions bind the observations to this qualified MIR.
POINTS = [
    ("readByte", "in-bounds", "movzx", ["eax", "BYTE PTR [r10]"]),
    ("product10", "source", "imul", ["rax", "r10"]),
    ("accumulated", "source", "add", ["eax", "r10d"]),
    ("lexicalFailure", "source", "jmp", None),
    ("productFailure", "source", "jmp", None),
    ("sumFailure", "source", "jmp", None),
    ("returnValue", "source", "lea", ["rsi", "[rbp-52]"]),
]


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)


def map_instructions(mir, worker):
    elf = File((ROOT / TARGET).read_bytes(), 2)
    fn, = [f for f in mir["functions"] if f["id"] == ["cj1UIntToken", "token", "parse"]]
    dis = subprocess.check_output(["objdump", "-dw", "--no-show-raw-insn", "-M", "intel",
                                   str(ROOT / TARGET)], text=True, timeout=15)
    words = [(int(pc, 16), mnemonic) for pc, mnemonic in
             re.findall(r"^\s*([a-f0-9]+):\s+([a-z0-9]+)", dis, re.M)]
    offset = {pc: i for i, (pc, _) in enumerate(words)}
    result = {}
    for node, role, operation, operands in POINTS:
        hits = []
        for block in fn["blocks"]:
            if block["role"] != role:
                continue
            for index, op in enumerate(block["instructions"]):
                origin = op["origin"]
                if origin["sourceNode"] != node or op["mnemonic"] != operation:
                    continue
                check(operands is None or operands == op["operands"], (node, op))
                check(origin["revision"] == worker.identity["SourceRevision"], origin)
                label = block["label"]
                address, mnemonic = words[offset[elf.by_name[label].address] + index]
                check(mnemonic == operation, (address, node, mnemonic))
                hits.append({"address": address, "label": label, "sourceBlock": origin["sourceBlock"],
                             "instruction": operation, "operands": op["operands"], "mirNode": op["id"]})
        check(len(hits) == 1, (node, hits))
        result[node] = hits[0]
    return result


def commands(mapping):
    lines = ["set pagination off", "set confirm off", "set debuginfod enabled off",
             "set disable-randomization off", "set startup-with-shell on"]
    args = {"readByte": ["*(unsigned char*)$r10"], "product10": ["$eax", "$r10d"],
            "accumulated": ["$eax", "$r10d"]}
    for name, site in mapping.items():
        values = args.get(name, [])
        fmt = '"' + "W83 " + name + " %u" * len(values) + '\\n"'
        lines.extend([f"break *{site['address']:#x}", "commands", "silent",
                      "printf " + ", ".join([fmt, *values]), "continue", "end"])
    # The deployed executable is opened by GDB before the inferior runs. Keep the
    # selected identity under observation at its first stop and at campaign end.
    lines.extend(["starti <request.bin >reply.bin 2>worker.err",
                  "python import gdb, hashlib; path='/proc/%d/exe' % gdb.selected_inferior().pid; "
                  "print('W83_IMAGE '+hashlib.sha256(open(path,'rb').read()).hexdigest())",
                  "continue", 'printf "W83_EXIT %d\\n", $_exitcode'])
    return "\n".join(lines) + "\n"


def expected_visits(token):
    visits = []
    for i, digit in enumerate(token):
        visits.append(["readByte", ord(digit)])
        if digit == "x":
            visits.append(["lexicalFailure"])
            break
        prefix = int(token[:i] or "0")
        visits.append(["product10", prefix, 10])
        if prefix * 10 > 2**32 - 1:
            visits.append(["productFailure"])
            break
        visits.append(["accumulated", prefix * 10, int(digit)])
        if int(token[:i+1]) > 2**32 - 1:
            visits.append(["sumFailure"])
            break
    else:
        visits.append(["returnValue"])
    return visits


def run_case(work, gdb, worker, token):
    req = wire.request(token)
    (work / "request.bin").write_bytes(req)
    process = subprocess.run([gdb, "-nx", "-nh", "--batch", "-x", "observe.gdb", str(ROOT / TARGET)],
                             cwd=work, env=os.environ | {"LC_ALL": "C", "DEBUGINFOD_URLS": ""},
                             capture_output=True, timeout=45)
    text = process.stdout.decode()
    check(process.returncode == 0, (process.returncode, text, process.stderr))
    image, = re.findall(r"^W83_IMAGE ([0-9a-f]{64})$", text, re.M)
    code, = re.findall(r"^W83_EXIT (\d+)$", text, re.M)
    check("sha256:" + image == worker.identity["ELFHash"] and code == "0", (image, code))
    events = []
    for line in text.splitlines():
        if line.startswith("W83 "):
            _, name, *values = line.split()
            events.append([name, *map(int, values)])
    check(events == expected_visits(token), (token, events, expected_visits(token)))
    reply, err = (work / "reply.bin").read_bytes(), (work / "worker.err").read_bytes()
    expected = wire.response(4294967295 if token == "4294967295" else "IntegerRange")
    plain = worker.exchange(req)
    check(reply == expected and err == b"" and plain["exitCode"] == 0 and
          plain["responseHex"] == reply.hex() and not plain["stderrHex"], (token, reply, err, plain))
    return {"token": token, "request": req.hex(), "inferiorImageHash": "sha256:" + image, "visits": events,
            "workerExit": int(code), "stdoutHex": reply.hex(), "stderrHex": err.hex(),
            "untracedReply": plain["responseHex"], "debuggerStderr": process.stderr.decode()}


def run(mir_path, destination):
    gdb = shutil.which("gdb")
    check(gdb, "GDB is required for this separate observation")
    raw = mir_path.read_bytes()
    build = json.loads((RELEASE / "hosted.manifest.json").read_bytes())
    check(sha(raw) == build["intermediates"]["module.mir"], "unqualified MIR bytes")
    with verified_worker() as worker, tempfile.TemporaryDirectory(prefix="aura-w83-trace-") as directory:
        check(build["buildID"] == worker.identity["BuildID"], "qualified BuildID required")
        work = Path(directory)
        mapping = map_instructions(json.loads(raw), worker)
        (work / "observe.gdb").write_text(commands(mapping))
        rows = [run_case(work, gdb, worker, token) for token in
                ("1x7", "5000000000", "4294967296", "4294967295")]
        check(sha((ROOT / TARGET).read_bytes()) == worker.identity["ELFHash"], "release bytes changed")
        proof = {"status": "Accepted", "format": "AURA.W8.3.NativeDigitTrace/1",
                 "scope": "Temporary software breakpoints in four new inferiors of the published ELF",
                 "identity": worker.identity, "mirFileHash": sha(raw), "instructionMap": mapping,
                 "fixtureAndObserverHash": sha(Path(__file__).read_bytes()),
                 "gdb": subprocess.check_output([gdb, "--version"], text=True).splitlines()[0],
                 "gdbHash": sha(Path(gdb).read_bytes()), "cases": rows}
    destination.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(proof, sort_keys=True, indent=2).encode() + b"\n"
    destination.write_bytes(data)
    print("Accepted", len(rows), sha(data))


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--mir", required=True, type=Path, help="module.mir from a matching retained RC1 build")
    options.add_argument("--output", required=True, type=Path)
    args = options.parse_args()
    run(args.mir, args.output)
