"""One hosted entry point for portable CJ1, locked SQLite projects and independent validation."""
import argparse
import json
import os
from pathlib import Path
import resource
import signal
import sqlite3
import subprocess
import sys
import tempfile

from .runner import LIMITS, qualify, validate
from w6.common import Issue, Snapshot, parse
from w1.wire import Failure
from w5.support import Fault


def arguments():
    parser=argparse.ArgumentParser(prog="aura-core0")
    parser.add_argument("command",choices=("build","validate"))
    parser.add_argument("source",type=Path)
    parser.add_argument("--output",required=True,type=Path,help="ELF path and basename for retained evidence")
    parser.add_argument("--project",help="project ID in a SQLite source")
    parser.add_argument("--revision",help="select an immutable SQLite revision")
    parser.add_argument("--store",type=Path,help="external CJ1 dependency store")
    return parser.parse_args()


def worker(a):
    output=a.output.absolute()
    if a.project:
        from .store import Store
        with Store(a.source) as db,tempfile.TemporaryDirectory(prefix="core0-selected-") as t:
            pin=db.pin(a.project,revision=a.revision)
            source=db.export(pin,Path(t))
            if a.command=="build":
                db.build(pin,output,keep_intermediates=True)
            return validate(source,output)
    if a.revision and parse(Snapshot().read(a.source)).get("revisionID")!=a.revision:
        raise Issue("SelectedRevision",a.revision)
    if a.command=="build":
        return qualify(a.source,output,store=a.store)
    return validate(a.source,output)


def bounded(argv,timeout=LIMITS["compilerSeconds"],memory=LIMITS["compilerMemoryBytes"]):
    def restrict():
        resource.setrlimit(resource.RLIMIT_AS,(memory,memory))
        resource.setrlimit(resource.RLIMIT_CPU,(timeout,timeout+1))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    proc=subprocess.Popen(argv,stdout=subprocess.PIPE,start_new_session=True,preexec_fn=restrict)
    try:
        stdout,_=proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        raise Issue("ResourceLimit","compiler wall clock","Unknown")
    if proc.returncode<0:
        raise Issue("WorkerSignal",-proc.returncode,"Unknown")
    return proc.returncode,stdout


def main():
    child=len(sys.argv)>1 and sys.argv[1]=="--worker"
    if child:
        sys.argv.pop(1)
    a=arguments()
    try:
        if child:
            result=worker(a)
            view={k:result.get(k) for k in ("status","validationID","revision","buildID","artifactHash","stages","observed","diagnostics")}
            print(json.dumps(view,ensure_ascii=False))
            return {"Accepted":0,"Rejected":1,"Unknown":2}[result["status"]]
        rc,stdout=bounded([sys.executable,"-B","-m","w7.cli","--worker",*sys.argv[1:]])
        if rc not in (0,1,2) or not stdout:
            raise Issue("WorkerUnavailable",rc,"Unknown")
        sys.stdout.buffer.write(stdout)
        return rc
    except (Failure,Fault) as e:
        report=e.report()
        if report.get("diagnostic",{}).get("code")=="ResourceLimit":
            report["status"]="Unknown"
        print(json.dumps(report,ensure_ascii=False))
        return 1 if report["status"]=="Rejected" else 2
    except (Issue,OSError,sqlite3.Error,ValueError,MemoryError,RuntimeError) as e:
        status=getattr(e,"status","Unknown")
        print(json.dumps({"status":status,"code":getattr(e,"code",type(e).__name__),"detail":str(e)},ensure_ascii=False))
        return 1 if status=="Rejected" else 2


if __name__=="__main__":
    raise SystemExit(main())

