"""Install signed Ubuntu packages into a private root and qualify the sealed RC1 archive."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from time import perf_counter

REPO=Path(__file__).resolve().parents[1]
OUT=REPO/"w7/results"
STATE=Path("/var/tmp/aura-core0-w7-clean")
MIRROR="https://archive.ubuntu.com/ubuntu"
PACKAGES=["python3","python3.14","python3.14-minimal","libpython3.14-minimal","libpython3.14-stdlib","python3-jsonschema",
          "python3-jsonschema-specifications","python3-referencing","python3-rpds-py","python3-attr","binutils",
          "binutils-x86-64-linux-gnu","binutils-common","libbinutils","libctf-nobfd0","libctf0","libgprofng0","libsframe3",
          "llvm-21","llvm-21-runtime","llvm-21-linker-tools","libllvm21","python3-minimal","libpython3-stdlib","gcc","gcc-15","libc6-dev"]
PREFIX="AURA-Core0-RC1"
QUERY="-f="+chr(36)+"{binary:Package}="+chr(36)+"{Version}\\n"


def publish(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        temporary=Path(f.name)
        f.write(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2).encode()+b"\n")
    os.replace(temporary,path)


def private_state():
    if os.geteuid()!=0:
        raise RuntimeError("a temporary root process is required to install packages in the private rootfs")
    STATE.mkdir(mode=0o700,exist_ok=True)
    if STATE.is_symlink() or STATE.stat().st_uid!=0 or STATE.stat().st_mode & 0o077:
        raise RuntimeError("private root state ownership / mode")


def run(args,timeout=600):
    process=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=timeout,
                           env={**os.environ,"DEBIAN_FRONTEND":"noninteractive","LC_ALL":"C"})
    if process.returncode:
        raise RuntimeError({"command":list(map(str,args)),"exit":process.returncode,
                            "stdout":process.stdout[-1800:],"stderr":process.stderr[-1800:]})
    return process.stdout


def prepare(resume=None):
    private_state()
    if resume and not re.fullmatch(r"root-[a-z0-9_]+",resume):
        raise ValueError("invalid private root name")
    target=STATE/resume if resume else Path(tempfile.mkdtemp(dir=STATE,prefix="root-"))
    if target.is_symlink() or not target.is_dir() or target.stat().st_uid!=0:
        raise RuntimeError("private root state missing")
    target.chmod(0o755)
    name="resolute"; cache=Path("/var/cache/apt/archives")
    info={"status":"Unknown","suite":name,"arch":"amd64","privateDirectory":target.name,
          "ubuntuMirror":MIRROR,"sharedHostKernel":platform.release(),"rootInstallation":"new debootstrap --variant=minbase",
          "cachedDebCount":len(list(cache.glob("*.deb"))),"debootstrap":run(["debootstrap","--version"]).strip()}
    start=perf_counter()
    try:
        key="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
        info["archiveKeyringSHA256"]=sha256(Path(key).read_bytes()).hexdigest()
        args=["debootstrap","--arch=amd64","--variant=minbase","--include=ca-certificates","--force-check-gpg",
              "--keyring="+key,name,target,MIRROR]
        if resume:
            previous=OUT/"clean-environment-setup.json"
            if previous.is_file():
                info["earlierAttempt"]=json.loads(previous.read_bytes()).get("diagnostic")
            if "VERSION_CODENAME=resolute" not in (target/"etc/os-release").read_text():
                raise ValueError("incomplete Ubuntu base")
        else:
            run(args,timeout=1200)
        (target/"etc/apt/sources.list").write_text("\n".join(
            f"deb [signed-by={key}] {MIRROR} {suite} main universe" for suite in (name,name+"-updates",name+"-security"))+"\n")
        service_guard=target/"usr/sbin/policy-rc.d"
        service_guard.write_text("#!/bin/sh\nexit 101\n");service_guard.chmod(0o755)
        inside=["chroot",str(target)]
        run([*inside,"apt-get","-o","Acquire::Retries=2","-o","APT::Update::Error-Mode=any","update"],timeout=400)
        installed=run(["dpkg-query","-W",QUERY,*PACKAGES]).splitlines()
        local=target/"tmp/aura-debs";local.mkdir(exist_ok=True)
        selected=[]; reused=[]
        for spec in installed:
            package,version=spec.split("=",1)
            candidates=list(cache.glob(package.split(":")[0]+"_*.deb"))
            chosen=None
            for path in candidates:
                if run(["dpkg-deb","-f",path,"Version"]).strip()!=version:continue
                meta=run(["apt-cache","show",spec])
                digest=sha256(path.read_bytes()).hexdigest()
                if re.search(r"^SHA256: "+digest+"$",meta,re.M):
                    shutil.copyfile(path,local/path.name)
                    chosen="/tmp/aura-debs/"+path.name;reused.append({"file":path.name,"sha256":digest});break
            selected.append(chosen or spec)
        run([*inside,"apt-get","-y","--no-install-recommends","install",*selected],timeout=1200)
        dpkg=run([*inside,"dpkg-query","-W",QUERY,*PACKAGES]).splitlines()
        if sorted(installed)!=sorted(dpkg):
            raise RuntimeError("pinned development package version mismatch")
        info.update(status="Accepted",packages=sorted(dpkg),reusedVerifiedDebs=reused,osRelease=(target/"etc/os-release").read_text(),
                    elapsedSeconds=round(perf_counter()-start,2),basePackageCount=len(run([*inside,"dpkg-query","-W"]).splitlines()))
        publish(STATE/"ready.json",{"name":target.name})
    except Exception as exc:
        info["diagnostic"]=str(exc)
        raise
    finally:
        publish(OUT/"clean-environment-setup.json",info)
    print("Fresh Ubuntu package installation Accepted",target.name,flush=True)


def digest(path):
    h=sha256()
    with path.open("rb") as f:
        while chunk:=f.read(1<<20):h.update(chunk)
    return h.hexdigest()


def extract(archive,parent):
    names=set();regular=set();size=0
    with tarfile.open(archive,"r:gz") as t:
        for entry in t:
            p=PurePosixPath(entry.name)
            local_link=entry.islnk() and entry.linkname in regular
            if not p.parts or p.parts[0]!=PREFIX or ".." in p.parts or str(p) in names or not (entry.isfile() or entry.isdir() or local_link):
                raise ValueError("unexpected archive member: "+entry.name)
            names.add(str(p));size+=entry.size
            if entry.isfile():regular.add(str(p))
            if len(names)>100000 or size>2<<30:
                raise ValueError("release archive input limit")
        t.extractall(parent,filter="data")
    app=parent/PREFIX
    manifest=json.loads((app/"RELEASE.json").read_bytes())
    expected=manifest["files"]
    actual={p.relative_to(app).as_posix():"sha256:"+digest(p) for p in sorted(app.rglob("*")) if p.is_file() and p!=app/"RELEASE.json"}
    if actual!=expected:raise ValueError("release file set or file hash disagreement")
    return app,len(expected)


def qualify(archive,digest_file):
    private_state()
    anchor=json.loads((STATE/"ready.json").read_bytes())["name"]
    if not re.fullmatch(r"root-[a-z0-9_]+",anchor):raise RuntimeError("invalid ready root")
    target=STATE/anchor
    if not target.is_dir() or target.is_symlink():raise RuntimeError("rootfs unavailable")
    # Parent is private; inside the mount namespace non-root must traverse /.
    target.chmod(0o755)
    for mountpoint in ("source","out"):
        (target/mountpoint).mkdir(mode=0o755,exist_ok=True)
    actual=digest(archive)
    if digest_file.read_text().split()[0].removeprefix("sha256:")!=actual:raise ValueError("external release SHA-256 mismatch")
    runs=[]
    with tempfile.TemporaryDirectory(prefix="trials-",dir=STATE) as scratch:
        for i in range(2):
            place=Path(scratch)/str(i);place.mkdir()
            app,count=extract(archive,place)
            output=place/"out";output.mkdir(mode=0o777);output.chmod(0o777)
            cmd=["bwrap","--unshare-user","--unshare-pid","--unshare-net","--new-session","--die-with-parent",
                 "--ro-bind",target,"/","--ro-bind",app,"/source","--bind",output,"/out","--proc","/proc","--dev","/dev",
                 "--tmpfs","/tmp","--clearenv","--setenv","PATH","/usr/bin:/bin","--setenv","HOME","/tmp",
                 "--setenv","LC_ALL","C","--setenv","PYTHONDONTWRITEBYTECODE","1","--chdir","/source","--cap-drop","ALL",
                 "--uid","65534","--gid","65534"]
            invocation=["/bin/sh","w7/aura"]
            source="w5/examples/F-modules.cj1"
            built=json.loads(run([*cmd,*invocation,"build",source,"--output","/out/F-modules"]))
            checked=json.loads(run([*cmd,*invocation,"validate",source,"--output","/out/F-modules"]))
            old="sha256:"+digest(app/"w5/artifacts/programs/F-modules/F-modules")
            image="sha256:"+digest(output/"F-modules")
            measured=json.loads(run([*cmd,"/usr/bin/python3","-B","-c",
                "import json,pathlib,sys;sys.path.insert(0,'/source');from w6.harness import run;"
                "r=run(pathlib.Path('/out/F-modules').read_bytes());"
                "print(json.dumps([r['exitCode'],r['stdout'].hex(),r['stderr'].hex(),r['signal']]))"]))
            if built["status"]!="Accepted" or checked["status"]!="Accepted" or old!=image or measured!=[109,"","",None]:
                raise RuntimeError({"observed":measured,"build":built,"checked":checked,"old":old,"new":image})
            artifacts={f.relative_to(output).as_posix():digest(f) for f in sorted(output.rglob("*"))
                       if f.is_file() and (f.name=="F-modules" or f.name=="F-modules.manifest.json" or f.parent.name=="F-modules.build")}
            runs.append({"testedFiles":count,"build":built,"validate":checked,"native":measured,"artifactHash":image,
                         "retainedHashes":artifacts,"buildManifest":json.loads((output/"F-modules.manifest.json").read_bytes()),
                         "validationManifest":json.loads((output/"F-modules.w7.json").read_bytes())})
    if runs[0]["retainedHashes"]!=runs[1]["retainedHashes"]:raise ValueError("two clean builds differ")
    result={"status":"Accepted","archiveSHA256":actual,"runs":runs,"installation":json.loads((OUT/"clean-environment-setup.json").read_bytes()),
            "scope":"two fresh unprivileged directory/process trials in one separately installed Ubuntu userspace on one WSL2 x86-64 kernel",
            "hardwareIndependence":"Unknown"}
    publish(OUT/"clean-environment.json",result)
    print("Accepted two fresh archive extractions, builds, independent validations and native runs",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("command",choices=["prepare","qualify"])
    parser.add_argument("--archive",type=Path,default=REPO/"w7/release/AURA-Core0-RC1.tar.gz")
    parser.add_argument("--checksum",type=Path,default=REPO/"w7/release/AURA-Core0-RC1.sha256")
    parser.add_argument("--resume",help="name of a previous private Ubuntu base directory")
    a=parser.parse_args()
    if a.command=="prepare":prepare(a.resume)
    else:qualify(a.archive,a.checksum)
