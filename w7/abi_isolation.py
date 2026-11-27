"""Run retained W6 validation and try the strict W5 build in a minimal root without LLVM."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from w6.common import ROOT, Issue, need
from w6.evidence import publish

TOOLS=("python3","as","ld","objdump","nm","objcopy","readelf")
CHILD=r'''
import json,os,shutil,sys
from pathlib import Path
from w6.pipeline import validate
from w5.driver import build
from w5.support import Fault
calls=[]
def audit(event,args):
    if event=="subprocess.Popen":calls.append(os.fsdecode(args[0]))
sys.addaudithook(audit)
fs={"bin":sorted(p.name for p in Path("/usr/bin").iterdir()),"llvmLibDirs":list(map(str,Path("/usr/lib").glob("llvm*"))),
    "llvmSharedObjects":list(map(str,Path("/lib/x86_64-linux-gnu").glob("libLLVM*"))),
    "which":{n:shutil.which(n) for n in ("llvm-objdump-21","llvm-objdump","clang","objdump")}}
report=validate("/source/w5/artifacts/programs/F-modules/F-modules",source="/source/w5/examples/F-modules.cj1",fresh=True)
try:
    build("/source/w5/examples/F-modules.cj1","/tmp/rebuilt",keep_intermediates=True)
    strict={"status":"Accepted"}
except Fault as exc:
    strict=exc.report()
print(json.dumps({"filesystem":fs,"invoked":calls,"W6":report,"strictW5":strict}))
'''


def probe():
    switch=shutil.which("bwrap")
    if not switch:
        raise Issue("IsolationUnavailable","bubblewrap","Unknown")
    tools={name:Path(shutil.which(name)) for name in TOOLS}
    version=f"{sys.version_info.major}.{sys.version_info.minor}"
    std=Path("/usr/lib/python"+version)
    dist=Path("/usr/lib/python3/dist-packages")
    dynamic=[*tools.values(),*(std/"lib-dynload").glob("*.so"),*(dist/"rpds").glob("*.so")]
    observed=subprocess.run(["ldd",*map(str,dynamic)],capture_output=True,text=True,timeout=70,check=True)
    libraries=set(re.findall(r"(/[^\s:]+)\s+\(0x[0-9a-f]+\)",observed.stdout))
    need(libraries and not any("LLVM" in path for path in libraries),"IsolationLibraries",sorted(libraries))
    # Start from an empty mount tree; host /usr/bin and LLVM prefixes are never mounted.
    args=[switch,"--unshare-user","--unshare-pid","--unshare-net","--new-session","--die-with-parent",
          "--proc","/proc","--dev","/dev","--tmpfs","/tmp","--dir","/etc","--dir","/usr/bin",
          "--ro-bind",str(ROOT),"/source","--ro-bind",str(std),str(std),"--ro-bind",str(dist),str(dist)]
    for name,source in tools.items():
        args+=["--ro-bind",str(source.resolve()),"/usr/bin/"+name]
    for target in sorted(libraries):
        args+=["--ro-bind",str(Path(target).resolve()),target]
    args+=["--clearenv","--setenv","PATH","/usr/bin","--setenv","PYTHONDONTWRITEBYTECODE","1",
           "--setenv","LC_ALL","C","--chdir","/source","/usr/bin/python3","-B","-c",CHILD]
    child=subprocess.run(args,capture_output=True,text=True,timeout=180)
    if child.returncode:
        raise Issue("IsolationUnavailable",{"exitCode":child.returncode,"stderr":child.stderr[-3500:]},"Unknown")
    result=json.loads(child.stdout)
    r=result["W6"];strict=result["strictW5"];fs=result["filesystem"]
    need(set(fs["bin"])==set(TOOLS) and not fs["llvmLibDirs"] and not fs["llvmSharedObjects"] and
         fs["which"]["llvm-objdump-21"] is None and fs["which"]["llvm-objdump"] is None,
         "IsolationMissing",fs)
    need(r["status"]=="Accepted" and r["provenance"]["installedBuildTools"]["llvm-objdump-21"] is None and
         all("llvm" not in cmd.lower() for cmd in result["invoked"]),"OfflineLLVM",{k:r[k] for k in ("status","diagnostics")})
    need(strict["status"]=="Unknown" and strict["diagnostic"]["code"]=="MissingTool" and "llvm" in str(strict["diagnostic"]["detail"]),
         "StrictToolDependency",strict)
    result.update(status="Accepted",mechanism="fresh user/mount/PID/network namespaces; read-only stage checkout; allowlisted executables + dynamic libraries; private tmpfs",
                  sharedLibraries=sorted(libraries),hostKernelShared=True)
    return result


if __name__=="__main__":
    try:
        result=probe()
    except Issue as exc:
        result={"status":exc.status,"code":exc.code,"detail":exc.detail}
    publish(ROOT/"w7/results/abi-no-llvm.json",result)
    print(result["status"],result.get("detail",""),flush=True)
    raise SystemExit(0 if result["status"]=="Accepted" else 1)
