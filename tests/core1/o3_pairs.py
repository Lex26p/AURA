"""Measure two further Q1 build pairs in the existing checkout (candidate, base / base, candidate)."""
import argparse
from contextlib import contextmanager
import fcntl
import signal
import subprocess
import sys

from o3_build import BASE, OUT, ROOT


def git(*args):
    return subprocess.check_output(["git",*args],cwd=ROOT)


@contextmanager
def producers(release):
    # Only switch the added/modified compiler sources in this measured delta.
    # Preserve an added file in the ignored output directory while measuring O2.
    changes = git("diff","--no-renames","--name-status",BASE,release,"--","native/core1-compiler").decode().splitlines()
    pairs = {}
    for line in changes:
        status, rel = line.split("\t")
        path = ROOT/rel
        if status not in ("A","M") or path.suffix!=".py" or path.parent!=ROOT/"native/core1-compiler":
            raise ValueError("unsupported producer change: "+line)
        old = git("show",BASE+":"+rel) if status=="M" else None
        new = git("show",release+":"+rel)
        if path.read_bytes()!=new:
            raise ValueError("producer differs from release: "+rel)
        pairs[path] = (old,new)
    assert pairs
    current = {p:new for p,(_,new) in pairs.items()}

    def switch(path,wanted):
        expected = current[path]
        if (path.read_bytes() if path.exists() else None)!=expected:
            raise ValueError("external change: "+str(path))
        if wanted==expected:
            return
        backup = OUT/("paired-saved-"+path.name)
        if wanted is None:
            if backup.exists():
                raise ValueError("occupied backup: "+str(backup))
            path.rename(backup)
        elif expected is None:
            if backup.read_bytes()!=wanted:
                raise ValueError("backup differs: "+str(backup))
            backup.rename(path)
        else:
            path.write_bytes(wanted)
        current[path] = wanted

    def select(label):
        for path,(old,new) in pairs.items():
            switch(path,old if label=="base" else new)
    try:
        yield select
    finally:
        failures = []
        for path,(_,new) in pairs.items():
            try:
                switch(path,new)
            except (ValueError,OSError) as error:
                failures.append(error)
        if failures:
            raise ExceptionGroup("could not restore all producer files",failures)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release",help="qualified candidate commit")
    parser.add_argument("--initial",action="store_true",help="also rebuild the first pair and diagnostic clients")
    args=parser.parse_args()
    release=git("rev-parse","--verify",args.release+"^{commit}").decode().strip()
    def stop(signum,frame):
        raise SystemExit(128+signum)
    signal.signal(signal.SIGTERM,stop)
    OUT.mkdir(parents=True,exist_ok=True)
    schedule = [("candidate","pair2"),("base","pair2"),("base","pair3"),("candidate","pair3")]
    if args.initial:
        schedule = [("base","initial"),("candidate","initial"),*schedule]
    with (OUT/"pairs.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with producers(release) as select:
            for version,trial in schedule:
                select(version)
                cases = ["q1","probe"] if trial=="initial" else ["q1"]
                subprocess.run(["systemd-run","--user","--quiet","--scope","-p","Delegate=yes",
                                sys.executable,"-B",str(ROOT/"tests/core1/o3_build.py"),version,trial,*cases],
                               cwd=ROOT,check=True)
