"""Inspect prior contracts and run the two affected predecessor paths."""
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from concurrency_contracts import program
from r13_compatibility import cli


def main():
    evidence = ROOT / "evidence/core1"
    samples = load(evidence / "r14-compatibility.json")["inspected"].copy()
    r14 = load(evidence / "r14-build-manifest.json")["products"]
    source = "examples/system-machine/freestanding.cj1"
    for product, path in [("startup", source), ("elf", "examples/elf64-loader/project.cj1")]:
        samples[path] = r14[product]["sources"]["project"]
    for path, pin in samples.items():
        assert sha(ROOT / path) == pin and cli("inspect", ROOT / path)["status"] == "Accepted", path
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        image = work / "freestanding"
        result = cli("build", ROOT / source, "--output", image)
        assert result["artifactHash"] == sha(image) == r14["startup"]["elf"]
        proc = subprocess.run([image], capture_output=True, timeout=20)
        words = [x for x, in struct.iter_unpack("<Q", proc.stdout)]
        assert not proc.stderr and proc.returncode == 0 and words == r14["startup"]["archivedRun"]["words"]
        resumed = program("resume", work, ROOT / "build/core1/r9/compiler/core1c")
        assert resumed["pass"], resumed
    record = {"status":"Accepted", "test":sha(Path(__file__)), "inspected":samples,
              "r14ELF":result["artifactHash"], "startupWords":words, "r6Await":resumed}
    (evidence / "r15-compatibility.json").write_text(json.dumps(record, indent=2, sort_keys=True)+"\n")
    print("Accepted", len(samples), "earlier projects, identical R14 freestanding ELF and R6 await on 1/2 workers")


if __name__ == "__main__":
    main()
