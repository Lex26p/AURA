"""Exercise affected historical profiles through the public compiler and the R6 scheduler."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from concurrency_contracts import negative, program


EVIDENCE = ROOT / "evidence/core1"


def cli(*args):
    p = subprocess.run(["sh", ROOT / "aura", *args], capture_output=True, timeout=420)
    assert p.returncode == 0 and not p.stderr, (p.stdout, p.stderr)
    return json.loads(p.stdout)


def historical_program(work, release, case, name):
    record = EVIDENCE / (release + "-contracts.json")
    accepted = next(row for row in load(record)["cases"] if row["id"] == case)
    source = ROOT / name
    assert accepted["pass"] and accepted["published"] and sha(source) == accepted["sourceHash"]
    image = work / case
    build = cli("build", source, "--output", image)
    assert build["status"] == "Accepted" and build["published"] and build["artifactHash"] == sha(image)
    run = subprocess.run([image], cwd=work, capture_output=True, timeout=30)
    actual = {"exit": run.returncode, "stdoutHex": run.stdout.hex(), "stderrHex": run.stderr.hex()}
    assert actual == {key: accepted[key] for key in actual}, (case, actual)
    return {"source": name, "sourceHash": sha(source), "baselineReceipt": sha(record),
            "releaseELF": accepted["elf"], "elf": sha(image), "buildID": build["buildID"], **actual}


def main():
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        controls = load(EVIDENCE / "r12-profile.json")["compatibility"]["inspected"]
        inspected = {}
        for name in controls:
            assert cli("inspect", ROOT / name)["status"] == "Accepted"
            inspected[name] = sha(ROOT / name)
        old = load(EVIDENCE / "r12-build-manifest.json")
        vmm = work / "vmm"
        assert cli("build", ROOT/"examples/virtual-memory/project.cj1", "--output", vmm)["artifactHash"] == old["elf"]
        words = old["archivedRun"]["inputWords"]
        p = subprocess.run([vmm], input=struct.pack("<"+"Q"*len(words), *words), capture_output=True, timeout=30)
        assert p.returncode == 0 and not p.stderr
        rows = list(map(list,struct.iter_unpack("<16Q",p.stdout)))
        assert rows == old["archivedRun"]["replies"]
        samples = {
            "r4Slices": historical_program(work, "r4", "slices", "examples/slices.cj1"),
            "r7Provenance": historical_program(work, "r7", "rawPointer", "examples/system/rawPointer.cj1"),
        }
        compiler = ROOT/"build/core1/r9/compiler/core1c"
        cases = [program(name,work,compiler) for name in ("moveBuffer","cancel","rollback")]
        rejects = [negative(row,work,compiler) for row in load(ROOT/"fixtures/core1/r6/negative.json")
                   if row["id"] in ("nonSend","sendSlice","captureConflict")]
        map_capture = {"id":"mapping-to-worker","source":"moveBuffer","code":"SendConstraintViolation",
                       "stage":"concurrency","lastAccepted":"frontend","edits":[{
                           "path":["modules",0,"functions",1,"params",0,"type"],"action":"set","value":"Mapping"}]}
        rejects.append(negative(map_capture,work,compiler))
        assert all(c["pass"] for c in cases+rejects)
        probe = work / "cancel-refusal"
        source = ROOT/"tests/core1/r13_task_cancel.c"
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pthread",source,"-o",probe],check=True)
        obs = subprocess.run([probe],env={**os.environ,"AURA_WORKERS":"1"},capture_output=True,check=True,timeout=30)
        assert not obs.stderr and b"borrowClosed=1 pending=1 retry=1 live=0" in obs.stdout
        result = {"status":"Accepted","inspected":inspected,"nativeControls":samples,"r12":{"elf":sha(vmm),"replies":rows},
                  "tasks":cases,"taskRejections":rejects,"cancelWithReleaseRefusal":{
                      "elf":sha(probe),"source":sha(source),"observation":obs.stdout.decode().strip()}}
    (EVIDENCE/"r13-compatibility.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(inspected),"historical inspections, R4 slices, R7 pointer provenance, R12 ELF identity,"
          " R6 transfer, rollback and cancellation")


if __name__ == "__main__":
    main()
