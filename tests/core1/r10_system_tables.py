"""Verify the hosted R7 registries against the R10 implementation in Linux."""
import json
import subprocess
from pathlib import Path
from allocation_contracts import ROOT, sha


def main():
    out=ROOT/"build/core1/r10/system"
    out.mkdir(parents=True,exist_ok=True)
    image=out/"system-tables"
    sources=[ROOT/"runtime/system.c",ROOT/"tests/core1/r10_system_tables.c"]
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-O2","-pthread",*sources,"-o",image],check=True)
    proc=subprocess.run([image],check=True,capture_output=True,timeout=20)
    assert not proc.stderr
    result={"status":"Accepted","elf":sha(image),"exit":proc.returncode,"observed":json.loads(proc.stdout),
            "sources":{str(p.relative_to(ROOT)):sha(p) for p in [*sources,ROOT/"runtime/system.h"]}}
    (ROOT/"evidence/core1/r10-system-tables.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(result["observed"])


if __name__=="__main__":
    main()
