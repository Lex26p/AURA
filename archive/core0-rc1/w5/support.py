"""Profile identities, reproducible tool invocations and pinned upstream sources."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "w5"
MAX_BYTES = 64 * 1024 * 1024
W4_SEAL = "75b329ac082421c916b3582cdde61ed9cf15a48c98d776f93a35569da7925ae4"
AS_ARGS = ["--64", "-L", "--fatal-warnings"]
LD_ARGS = ["-m", "elf_x86_64", "-static", "-nostdlib", "--no-undefined", "--fatal-warnings",
           "--build-id=none", "--discard-none", "-z", "noexecstack", "-z", "max-page-size=4096",
           "-T", "core0.ld", "-Map=link.map", "-o", "image"]
FILENAME = re.compile(r"[A-Za-z0-9_.-]+\Z")


class Fault(Exception):
    def __init__(self, code, detail, *, stage="driver", status="Rejected"):
        super().__init__(code, str(detail))
        self.code, self.detail, self.stage, self.status = code, detail, stage, status

    def report(self):
        return {"status":self.status,"diagnostic":{"stage":self.stage,"code":self.code,"detail":self.detail}}


def wire(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()


def sha(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def bounded(path):
    path=Path(path)
    with path.open("rb") as stream:
        if os.fstat(stream.fileno()).st_size>MAX_BYTES:
            raise Fault("ResourceLimit",str(path),status="Unknown")
        raw=stream.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES:
        raise Fault("ResourceLimit",str(path),status="Unknown")
    return raw


def parse(raw):
    def unique(pairs):
        row={}
        for k,v in pairs:
            if k in row:
                raise Fault("InvalidEvidence","duplicate field "+k)
            row[k]=v
        return row
    return json.loads(raw,object_pairs_hook=unique)


def check(ok, code, detail, stage="validation"):
    if not ok:
        raise Fault(code,detail,stage=stage)


def attest():
    """Anchor the W0-W4 files to their actual accepted reports before running stages."""
    manifest=bounded(ROOT/"w4/manifest.json")
    check(sha(manifest)[7:]==W4_SEAL,"BaselineMismatch","W4 delivery")
    delivery=parse(manifest)
    files={**delivery["sourceBaselinesSHA256"],**delivery["filesSHA256"]}
    pinned=parse(bounded(ROOT/"manifests/baseline.json"))
    files.update({k:v[7:] for k,v in pinned["files"].items()})
    for stage,count in (("w1",9),("w2",15),("w3",19)):
        report=bounded(ROOT/(stage.upper()+"_ACCEPTANCE.md")).decode()
        pattern=(r"\| (\w+\.py) \| ([a-f0-9]{64}) \|" if stage=="w1" else
                 r"\| `("+stage+r"/[^`]+)` \| `([a-f0-9]{64})` \|")
        rows=re.findall(pattern,report)
        check(len(rows)==count,"BaselineMismatch",stage+" file count")
        for path,digest in rows:
            files[stage+"/"+path if stage=="w1" else path]=digest
    for name,digest in files.items():
        check(sha(bounded(ROOT/name))[7:]==digest,"BaselineMismatch",name)
    return {"w0":delivery["sourceBaselinesSHA256"]["manifests/baseline.json"],"w4":W4_SEAL,
            "sourceClosure":sha(wire(files))}


def tool(args, cwd=None, timeout=45):
    env={"PATH":os.defpath,"LC_ALL":"C","SOURCE_DATE_EPOCH":"0"}
    try:
        p=subprocess.run(args,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    except FileNotFoundError as exc:
        raise Fault("MissingTool",args[0],stage="toolchain",status="Unknown") from exc
    except subprocess.TimeoutExpired as exc:
        raise Fault("ResourceLimit",args[0]+" timeout",stage="toolchain",status="Unknown") from exc
    if p.returncode:
        raise Fault("ToolFailure",{"tool":args[0],"exit":p.returncode,"stderr":p.stderr.decode(errors="replace")[:6000]},stage=args[0])
    return p.stdout


def toolchain():
    if sys.platform!="linux" or platform.machine()!="x86_64":
        raise Fault("TargetUnavailable","Linux x86_64 required",status="Unknown")
    result={"python":{"version":platform.python_version(),"sha256":sha(bounded(sys.executable))}}
    for name in ("as","ld","objdump","nm","objcopy","readelf","llvm-objdump"):
        command=name
        if name=="llvm-objdump":
            command=next((n for n in ("llvm-objdump-21","llvm-objdump") if shutil.which(n,path=os.defpath)),name)
        path=shutil.which(command,path=os.defpath)
        if not path:
            raise Fault("MissingTool",command,stage="toolchain",status="Unknown")
        result[name]={"command":command,"version":tool([path,"--version"]).decode().splitlines()[0],
                      "sha256":sha(bounded(path))}
    return result
