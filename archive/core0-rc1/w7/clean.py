"""Install the unpacked Python bootstrap in two fresh directories and compare all retained outputs."""
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from w6.common import need,parse,sha
from w6.evidence import publish
from .runner import HERE
from .delivery import DEST,NAME,unpack


def process(argv,root,env,timeout=195):
    p=subprocess.run(list(map(str,argv)),cwd=root,env=env,timeout=timeout,capture_output=True)
    need(p.returncode==0,"CleanProcess",{"argv":list(map(str,argv)),"exit":p.returncode,
         "stdout":p.stdout[-3000:].decode(errors="replace"),"stderr":p.stderr[-3000:].decode(errors="replace")})
    return p.stdout


def install(root,scratch,seed):
    env={"PATH":"/usr/bin:/bin","HOME":str(scratch),"LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1","PYTHONHASHSEED":str(seed)}
    venv=scratch/"venv"
    process([sys.executable,"-B","-m","venv","--system-site-packages","--without-pip",venv],root,env)
    interpreter=venv/"bin/python3"
    env["PATH"]=str(venv/"bin")+":/usr/bin:/bin"
    # Bootstrap bytecode is rebuilt from the delivered sources into the new prefix.
    cache=scratch/"bytecode"
    setup="import compileall,sys;sys.pycache_prefix=sys.argv[1];ok=all(compileall.compile_dir(p,quiet=2,force=True) for p in sys.argv[2:]);sys.exit(0 if ok else 1)"
    process([interpreter,"-c",setup,cache,"w1","w2","w3","w4","w5","w6","w7"],root,env)
    return interpreter,env,len(list(cache.rglob("*.pyc")))


def inventory(exe):
    side=Path(str(exe)+".manifest.json"); raw=side.read_bytes();m=parse(raw)
    folder=Path(str(exe)+".build")
    hashes={p.name:sha(p.read_bytes()) for p in folder.iterdir() if p.is_file()}
    return {"retained":hashes,"ELF":sha(exe.read_bytes()),"manifest":sha(raw),"buildID":m["buildID"]}


def main():
    sealed=(DEST.parent/(NAME+".sha256")).read_text().split()[0]
    need(sha(DEST.read_bytes())[7:]==sealed,"ArchiveDigest","downloaded release")
    results=[]
    with tempfile.TemporaryDirectory(prefix="aura-w7-clean-") as td:
        for index,seed in enumerate((9187,346)):
            base=Path(td)/("independent-"+str(index));base.mkdir()
            root,manifest=unpack(DEST,base)
            interpreter,env,compiled=install(root,base,seed)
            tests=["w5/examples/F-modules.cj1",next(iter(sorted(p.relative_to(root).as_posix() for p in (root/"w7/corpus").glob("memory-*.cj1")))),
                   next(iter(sorted(p.relative_to(root).as_posix() for p in (root/"w7/heldout").glob("*.cj1"))))]
            rows={}
            for src in tests:
                exe=base/"out"/Path(src).stem/"program"
                proof=parse(process([interpreter,"-B","-m","w7.cli","build",src,"--output",exe],root,env))
                need(proof["status"]=="Accepted","CleanBuild",src)
                validation=parse(process([interpreter,"-B","-m","w7.cli","validate",src,"--output",exe],root,env))
                need(validation["status"]=="Accepted" and validation["artifactHash"]==proof["artifactHash"],"CleanReopen",src)
                rows[src]={"artifacts":inventory(exe),"checked":proof["stages"],"observed":proof["observed"],
                           "validationID":validation["validationID"],"scope":"all W6 static stages + W7 differential native execution"}
            results.append({"seed":seed,"filesVerified":len(manifest["files"]),"compiledPythonFiles":compiled,"programs":rows})
        for src,a in results[0]["programs"].items():
            b=results[1]["programs"][src]
            need(a["artifacts"]==b["artifacts"] and a["observed"]==b["observed"] and a["checked"]==b["checked"],"Reproducibility",src)
    out={"status":"Accepted","releaseHash":"sha256:"+sealed,"runs":results,"environment":platform.freedesktop_os_release(),
         "kernel":platform.release(),"scope":"new extraction, venv using installed Ubuntu packages, isolated compiler processes per build; shared host kernel"}
    publish(HERE/"results/clean.json",out)
    print("Accepted",sealed,len(results[0]["programs"]),flush=True)


if __name__=="__main__":main()

