"""Measure cumulative O2 revisions in one checkout; restore the exact starting bytes."""
import argparse
from contextlib import contextmanager
import fcntl
import signal
import subprocess
import sys

from bench import BASE, HERE, ROOT


ORDER = ("base","cc05","cc01","cc02","all")
FILES = {
    "cc05":("consistency_machine.py",),
    "cc01":("structured_backend.py","consistency_trace.py","region_backend.py","execution_ownership_backend.py"),
    "cc02":("structured_build.py",),
    "all":("consistency_native.py","consistency_operands.py"),
}


def git_file(ref,path):
    return subprocess.check_output(["git","show",ref+":"+path.relative_to(ROOT).as_posix()],cwd=ROOT)


@contextmanager
def revisions(release):
    final = subprocess.check_output(["git","rev-parse","--verify",release+"^{commit}"],cwd=ROOT,text=True).strip()
    paths = {ROOT/"native/core1-compiler"/f:variant for variant,files in FILES.items() for f in files}
    old = {p:git_file(BASE,p) for p in paths}
    new = {p:git_file(final,p) for p in paths}
    current = new.copy()
    if any(p.read_bytes()!=data for p,data in new.items()):
        raise ValueError("start at the exact qualified candidate with clean producer files")

    def select(variant):
        for p,first in paths.items():
            data = new[p] if ORDER.index(first)<=ORDER.index(variant) else old[p]
            if p.read_bytes()!=current[p]:
                raise ValueError(f"external change to {p}; preserving that file")
            if data!=current[p]:
                p.write_bytes(data)
                current[p]=data
    try:
        yield select
    finally:
        for p,data in new.items():
            if current[p]!=data and p.read_bytes()==current[p]:
                p.write_bytes(data)


def block(variant,label,modes,*,trace=False,populated=None):
    cmd = ["systemd-run","--user","--quiet","--scope","-p","Delegate=yes",
           sys.executable,"-B",str(HERE/"bench.py"),variant,label,*modes]
    if trace:
        cmd.append("--trace")
    if populated:
        cmd.extend(["--output-block",populated])
    subprocess.run(cmd,cwd=ROOT,check=True)


def main(args):
    # Reverse pairs share the warm publication and immutable pre-edit revision
    # of the forward pass. Only producer files change between commands.
    schedule = ([(v,["cold"]) for v in ORDER[1:]] +
                [(v,["warm"]) for v in reversed(ORDER[1:])] +
                [("base",["repeat"]),("all",["repeat"])])
    lock = ROOT/"build/core1/o2/matrix.lock"
    lock.parent.mkdir(parents=True,exist_ok=True)
    with lock.open("a") as stream:
        fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with revisions(args.release) as select:
            def intermediate_profiles():
                for version in ORDER[1:-1]:
                    select(version)
                    block(version,args.block+"-trace",["cold"],trace=True)
            if args.intermediate_profiles_only:
                intermediate_profiles()
                return
            if args.with_baseline:
                select("base")
                block("base",args.baseline_block,["cold","warm","repeat"])
                block("base","profile",["cold"],trace=True)
            for variant,modes in schedule:
                select(variant)
                if variant=="base":
                    block(variant,args.block,modes,populated=args.baseline_block)
                else:
                    block(variant,args.block,modes)
            select("all")
            block("all",args.block+"-trace",["cold"],trace=True)
            intermediate_profiles()


if __name__=="__main__":
    def interrupted(signum, frame):
        raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,interrupted)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release",help="commit containing all four measured candidates")
    parser.add_argument("--baseline-block",default="initial")
    parser.add_argument("--block",required=True,help="fresh label for this paired series")
    parser.add_argument("--with-baseline",action="store_true",help="also measure the initial unmodified producer")
    parser.add_argument("--intermediate-profiles-only",action="store_true",help="run only the three incremental instrumentation pairs")
    main(parser.parse_args())
