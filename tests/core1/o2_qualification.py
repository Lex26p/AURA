"""Exercise the real verifier and R17 atomic publication after the measured changes."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from r17_suite import ROOT, Session
from r19_listing import rejected_candidate

sys.path.insert(0,str(ROOT/"research/optimization/o2"))
from bench import OUT, SCRATCH, digest, load, save, setup, words


def verify(image, source):
    pin = load(Path(str(image)+".manifest.json"))["buildID"]
    run = subprocess.run(["sh",ROOT/"aura","verify",image,"--source",source,"--build-id",pin],
                         check=True,capture_output=True)
    reply = json.loads(run.stdout)
    assert not run.stderr and reply["buildID"]==pin and reply["status"]=="Accepted" and not reply["diagnostics"]
    return reply


def main(block):
    source,seed,req,_ = setup("all")
    full = SCRATCH/("full-all-"+block)/"program"
    pmm = verify(full,source)
    with TemporaryDirectory(dir=SCRATCH) as tmp:
        session = Session(Path(tmp),ROOT/"examples/flow/group-u64.cj1")
        shutil.copytree(seed/"workspace",session.store,symlinks=True)
        session.rev = req["baseRevision"]
        base = session.directory
        original = digest((base/"program").read_bytes())
        args = [3,(1<<64)-1,2,5,1,7,2,3]
        assert words(base/"program",args)==[0,2,1,7,2,8]
        changes = req["changes"]
        preview = session.call("Validate",changes=changes)
        assert not preview["published"]
        fault = rejected_candidate(session,changes,base/"program.build/structured.o")
        assert session.directory==base and digest((base/"program").read_bytes())==original
        assert words(base/"program",args)==[0,2,1,7,2,8]
        session.call("Verify")
        published = session.call("Patch",changes=changes,compareFull=True,reason="Qualify the measured Q8 function edit")
        assert published["incremental"]["reference"]["identical"]
        current = session.call("Verify")
        new_words = words(session.directory/"program",args)
        assert new_words==[0,2,1,8,2,10]
        conflict = session.call("Patch",expected="RevisionConflict",baseRevision=req["baseRevision"],changes=changes)
        assert digest((base/"program").read_bytes())==original
        record = {"test":digest(Path(__file__).read_bytes()),"pmm":pmm,"original":original,
                  "negative":fault["code"],"priorVerifiedAfterRefusal":True,"conflict":conflict["code"],
                  "q8":current,"independentFull":published["incremental"]["reference"],
                  "inputs":args,"originalWords":[0,2,1,7,2,8],"editedWords":new_words}
        save(OUT.parent/"o2-compatibility.json",record)
        print("Accepted PMM Verify, Q8 full/incremental ELF, atomic refusal and preserved revision")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--block",default="paired")
    main(parser.parse_args().block)
