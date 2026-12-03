"""Sample earlier public profiles and execute the R13 product through the current driver."""
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from r13_compatibility import cli


def main():
    evidence=ROOT/"evidence/core1"
    previous=load(evidence/"r13-build-manifest.json")
    samples=dict(load(evidence/"r13-compatibility.json")["inspected"])
    for source in ("examples/physical-memory/project.cj1","examples/virtual-memory/project.cj1","examples/memory-regions/project.cj1"):
        samples[source]=sha(ROOT/source)
    for name,pin in samples.items():
        assert sha(ROOT/name)==pin and cli("inspect",ROOT/name)["status"]=="Accepted",name
    control=previous["archivedAutomaticCleanup"]
    with TemporaryDirectory() as tmp:
        image=Path(tmp)/"r13-regions"
        build=cli("build",ROOT/"examples/memory-regions/project.cj1","--output",image)
        assert sha(image)==build["artifactHash"]==previous["elf"]
        run=subprocess.run([image],input=struct.pack("<8Q",*control["input"]),capture_output=True,timeout=20)
        rows=[list(row) for row in struct.iter_unpack("<4Q",run.stdout)]
        assert not run.stderr and rows==control["replies"] and run.returncode==control["exit"]
    result={"status":"Accepted","test":sha(Path(__file__)),"inspected":samples,"r13ELF":previous["elf"],
            "observations":rows,"exit":run.returncode}
    (evidence/"r14-compatibility.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(samples),"earlier projects and byte-identical R13 ELF with verified cleanup")


if __name__=="__main__":
    main()
