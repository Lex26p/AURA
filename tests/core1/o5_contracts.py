"""Run targeted scheduler, ownership and deterministic wake/rollback controls."""
import argparse
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_package import canonical
from o5_products import DEST, OUT, ROOT, cli, load, save, sha
from r15_cancel_wait import model as cancel_model
from r15_scheduler import run_case


def controls(variant):
    program = OUT/variant/"r15/program"
    worker = program.parent/"program.build/execution-workers.o"
    with TemporaryDirectory(prefix="aura-o5-contracts-") as tmp:
        work = Path(tmp)
        probe = work/"team"
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-pthread",
                        ROOT/"tests/core1/o5_team_contract.c",worker,"-Wl,--wrap=pthread_create",
                        "-Wl,--wrap=pthread_join","-Wl,--wrap=pthread_cond_wait","-o",probe],check=True)
        expected = "rollback 1 joined, 0 callbacks; retry 4 joined once; broadcast 3 x 4; late waiter 3"
        for _ in range(2):
            checked = subprocess.run([probe],timeout=15,check=True,capture_output=True,text=True)
            assert checked.stdout.strip()==expected and not checked.stderr
        # These two stock clients include duplicate publication, refusal after
        # closure, pending ownership, cancellation and inter-worker resumption.
        small=run_case(program,work,31,1,0)
        loaded=run_case(program,work,63,4,1_000_000)
        source,image=work/"cancel.cj1",work/"cancel"
        source.write_bytes(canonical(cancel_model()))
        built=cli("build",source,"--output",image)
        receipt=cli("verify",image,"--source",source,"--build-id",built["buildID"])
        words=[]
        for _ in range(2):
            trial=subprocess.run([image],check=True,capture_output=True,timeout=20)
            words=[w for w, in struct.iter_unpack("<Q",trial.stdout)]
            assert words==[0,11,1,0,2] and not trial.stderr
        return {"teamObject":sha(worker),"teamProbe":sha(probe),"teamControl":expected,
                "r15Elf":sha(program),"scheduler":[small,loaded],
                "cancel":{"source":sha(source),"verify":receipt,"output":words,"repetitions":2}}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","candidate"))
    args=parser.parse_args()
    result=controls(args.variant)
    save(DEST/("o5-"+args.variant+"-contracts.json"),result)
    print("Accepted targeted R15 FIFO/publication, release, cancel, rollback and wake controls")
