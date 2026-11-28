"""Observe native execution in the compiler and exercise process-level cache behaviour."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import resource
import signal
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
POINTS = {
    "start":"auraStage1","dNext":"nativeDriver","decode":"nativeFrontend","parse":"cj1UIntToken","typeFunctions":"nativeSemantic",
    "semBuild":"nativeSemantic","boBuild":"nativeBackend","bmAllocate":"nativeBackend",
    "bmBuildPlans":"nativeBackend","baEmit":"nativeBackend",
}


def symbol(project, name):
    owner="token" if project=="cj1UIntToken" else "impl"
    return "aura_f_" + "_".join(part.encode().hex() for part in (project,owner,name))


def capture(command, **kwargs):
    return subprocess.run(list(map(str, command)),capture_output=True,
                          timeout=240, **kwargs)


def census(pid, seen):
    """Sampling can miss short-lived children; the adapter also records every tool launch."""
    pending = [pid]
    while pending:
        parent = pending.pop()
        try:
            children = (Path(f"/proc/{parent}/task/{parent}/children").read_text() or "").split()
        except (FileNotFoundError, ProcessLookupError):
            continue
        for child in children:
            proc = Path("/proc")/child
            try:
                exe = str((proc/"exe").readlink())
                argv = tuple(os.fsdecode(arg) for arg in (proc/"cmdline").read_bytes().split(b"\0") if arg)
                if argv:
                    seen.add((parent,int(child),exe,argv))
            except (FileNotFoundError, ProcessLookupError):
                pass
            pending.append(int(child))


def traced(exe, source, folder, cache):
    data = exe.read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H",data,18)[0] == 62
    nm = capture(["nm","--defined-only",exe],check=True).stdout.decode().splitlines()
    code = {line.split()[-1] for line in nm if len(line.split()) == 3 and line.split()[1] in ("t","T")}
    labels = {name:symbol(project,name) for name,project in POINTS.items()}
    assert set(labels.values()) <= code, set(labels.values()) - code
    version = capture([exe,"--version"],check=True).stdout.decode().strip()
    needed = re.findall(r"\(NEEDED\).*?\[(.+?)\]",capture(["readelf","-d",exe],check=True).stdout.decode())
    assert not any("python" in name for name in needed)
    commands = ["set pagination off","set confirm off","set debuginfod enabled off",
                "set follow-fork-mode parent","set detach-on-fork on"]
    for name,label in labels.items():
        commands += ["tbreak " + label,"commands","silent",f'printf "AURA_NATIVE_HIT {name}\\n"',"continue","end"]
    commands.append("run")
    script, log, report = folder/"observe.gdb", folder/"trace.log", folder/"cold.json"
    script.write_text("\n".join(commands)+"\n")
    output = folder/"cold"
    argv = ["gdb","-q","-nx","-batch","-iex","set auto-load off","-x",script,"--args",exe,"build",source,
            "--cache",cache,"--output",output,"--diagnostics",report]
    seen = set()
    with log.open("wb") as stream:
        proc = subprocess.Popen(list(map(str,argv)),stdout=stream,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            start = monotonic()
            while proc.poll() is None:
                census(proc.pid, seen)
                if monotonic()-start > 240:
                    raise TimeoutError("GDB run of Stage1")
                sleep(0.01)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    trace = log.read_text(errors="replace")
    hits = re.findall(r"^AURA_NATIVE_HIT (\w+)$",trace,re.MULTILINE)
    assert hits == list(POINTS), (hits,trace[-3000:])
    assert proc.returncode == 0 and report.is_file(), trace[-2000:]
    result = json.loads(report.read_bytes())
    assert result["status"] == "Accepted" and result["reused"] == [], result
    audit = result["adapterAudit"]
    assert audit["pythonProducerCalls"] == 0 and audit["nativeLibraryLoads"] == 0
    assert all(audit["tools"].get(k,0)>0 for k in ("as","ld"))
    compilers = {pid for _,pid,path,_ in seen if path==str(exe)}
    helpers = [(p,pid,args) for p,pid,_,args in seen if args[:4] ==
               ("/usr/bin/python3","-I","-B",str(ROOT/"native/stage1/adapter.py"))]
    assert len({pid for p,pid,_ in helpers if p in compilers}) == 1, (compilers,helpers)
    compiler_id="sha256:"+sha256(data).hexdigest()
    manifest_data=exe.with_name(exe.name+".manifest.json").read_bytes()
    manifest=json.loads(manifest_data)
    producer=result["compiler"]
    assert producer["artifactHash"]==compiler_id and all(producer[key]==manifest[key] for key in producer)
    observed = {"compilerELF":compiler_id,"compilerManifest":"sha256:"+sha256(manifest_data).hexdigest(),
                "compilerBuildID":producer["buildID"],"stage0BuildID":producer["stage0BuildID"],
                "version":version,"neededLibraries":needed,
                "nativeBreakpoints":hits,"symbols":labels,"adapterDirectChild":True,"adapterAudit":audit,
                "sampledExecutableNames":sorted({Path(path).name for _,_,path,_ in seen})}
    return observed, result, output


def interrupt_validation(exe, source, folder):
    output=folder/"deadline"
    report=folder/"deadline.json"
    script=folder/"deadline.gdb"
    script.write_text("\n".join((
        "set pagination off","set confirm off","set debuginfod enabled off","set follow-fork-mode parent",
        "set detach-on-fork on","handle SIGALRM nostop noprint pass","tbreak "+symbol("nativeBackend","boValidate"),
        "commands","silent",'printf "AURA_DEADLINE_IN_NATIVE_VALIDATOR\\n"',"signal SIGALRM","end","run",""
    )))
    observed=capture(["gdb","-q","-nx","-batch","-iex","set auto-load off","-x",script,"--args",exe,
                      "build",source,"--output",output,"--diagnostics",report])
    assert observed.returncode==0 and b"AURA_DEADLINE_IN_NATIVE_VALIDATOR" in observed.stdout, observed.stderr
    result=json.loads(report.read_bytes())
    assert result["status"]=="Unknown" and result["stages"]["oir"]=="Unknown" and result["lastAccepted"]=="semantic"
    assert result["diagnostics"][0]["code"]=="ResourceLimit" and not output.exists()
    return {"delivered":"SIGALRM","interrupted":"boValidate","status":"Unknown",
            "lastAccepted":result["lastAccepted"],"diagnostics":result["diagnostics"],"publishedELF":False}


def exercise(exe, source, expected):
    with TemporaryDirectory(prefix="aura-stage1-observe-") as tmp:
        base=Path(tmp)
        cache=base/"cache"
        evidence, cold, cold_output = traced(exe,source,base,cache)
        evidence["nativeDeadline"]=interrupt_validation(exe,source,base)
        run = capture([cold_output])
        assert run.returncode == expected and not run.stdout and not run.stderr
        warm=[]
        for kind,extra in (("reuse",[]),("clean",["--clean"])):
            output = base/kind
            r=capture([exe,"build",source,"--output",output,"--cache",cache,*extra],check=True)
            row=json.loads(r.stdout)
            assert row["reused"] == (["oir"] if kind == "reuse" else [])
            assert row["status"] == "Accepted" and row["artifactHash"] == cold["artifactHash"]
            assert row["buildID"] == cold["buildID"] and row["validationID"] == cold["validationID"]
            assert output.read_bytes() == cold_output.read_bytes()
            warm.append({"invocation":kind,"reused":row["reused"],"status":row["status"]})
        output=base/"unpublished"
        diag=base/"rejected.json"
        bad=capture([exe,"build",source,"--target","no-such-target","--output",output,"--diagnostics",diag])
        rejected=json.loads(bad.stdout)
        assert bad.returncode == 1 and rejected["status"] == "Rejected" and not output.exists()
        assert rejected["lastAccepted"] is None and rejected["stages"]["pin"]=="Rejected"
        assert rejected["diagnostics"][0]["code"]=="UnsupportedProfile" and json.loads(diag.read_bytes())==rejected
        old_manifest=cold_output.with_name(cold_output.name+".manifest.json").read_bytes()
        stale=capture([exe,"build",source,"--profile","missing","--output",cold_output])
        assert stale.returncode==1 and json.loads(stale.stdout)["status"]=="Rejected"
        assert "sha256:"+sha256(cold_output.read_bytes()).hexdigest()==cold["artifactHash"]
        assert old_manifest==cold_output.with_name(cold_output.name+".manifest.json").read_bytes()
        unavailable_parent=base/"ordinary-file"
        unavailable_parent.write_bytes(b"diagnostic path boundary")
        conflict_output=base/"diagnostic-conflict"
        rr=capture([exe,"build",source,"--output",conflict_output,"--diagnostics",unavailable_parent/"details.json"])
        conflict=json.loads(rr.stdout)
        assert rr.returncode==1 and conflict["status"]=="Rejected" and conflict["lastAccepted"] is None
        assert conflict["stages"]["pin"]=="Rejected" and conflict["diagnostics"][0]["code"]=="OutputConflict"
        assert not conflict_output.exists() and unavailable_parent.read_bytes()==b"diagnostic path boundary"
        stored,=(base/"diagnostic-conflict.failures").glob("*.json")
        assert json.loads(stored.read_bytes())["diagnostics"]==conflict["diagnostics"]
        def limit_files():
            # Three stdio descriptors plus two free slots. Loading and the arena
            # succeed, but creating two adapter pipes cannot succeed.
            resource.setrlimit(resource.RLIMIT_NOFILE,(5,5))
        old_source=sha256(source.read_bytes()).digest()
        missing=base/"no-service"
        failed=capture([exe,"build",source,"--output",missing,"--diagnostics",source],preexec_fn=limit_files)
        fallback=json.loads(failed.stdout)
        assert failed.returncode==2 and fallback["status"]=="Unknown" and fallback["lastAccepted"] is None
        assert fallback["diagnostics"][0]["code"]=="PlatformUnavailable" and not missing.exists()
        stored,=(base/"no-service.failures").glob("*.json")
        assert json.loads(stored.read_bytes())==fallback and sha256(source.read_bytes()).digest()==old_source
        evidence.update(sourceRevision=cold["revision"],sourceRoot=cold["root"],exitCode=run.returncode,
                        outputHash=cold["artifactHash"],buildID=cold["buildID"],validationID=cold["validationID"],
                        independentInvocations=warm,rejection={"status":rejected["status"],
                        "diagnostics":rejected["diagnostics"],"publishedELF":False,
                        "priorAcceptedELFAndManifestPreserved":True},
                        diagnosticsPathConflict={"status":conflict["status"],"diagnostics":conflict["diagnostics"],
                                                 "failureReceipt":True,"publishedELF":False},
                        unavailableAdapter={"status":"Unknown","diagnostics":fallback["diagnostics"],
                                            "failureReceipt":True,"sourcePreserved":True})
        return evidence


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",required=True,type=Path)
    parser.add_argument("--source",required=True,type=Path)
    parser.add_argument("--expected-exit",required=True,type=int)
    parser.add_argument("--evidence",type=Path,required=True)
    options=parser.parse_args()
    result=exercise(options.compiler.resolve(),options.source.resolve(),options.expected_exit)
    options.evidence.parent.mkdir(parents=True,exist_ok=True)
    options.evidence.write_text(json.dumps({"status":"Accepted",**result},indent=2)+"\n",encoding="utf-8")
    print("Accepted", *result["nativeBreakpoints"], result["outputHash"])
