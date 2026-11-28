"""Run a qualification command in a disposable Linux copy of the frozen bootstrap."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("catalog","docs","fixtures","manifests","oracle","platform","schemas","spec","tests","w1","w2","w3","w4","w5","w6")


def main():
    if not sys.argv[1:] or sys.platform!="linux":
        raise SystemExit("usage on Linux: python3 -B w7/isolated.py MODULE [ARG ...]")
    with tempfile.TemporaryDirectory(prefix="aura-w7-") as d:
        root=Path(d)
        for name in FOLDERS:
            shutil.copytree(ROOT/name,root/name,ignore=shutil.ignore_patterns("__pycache__"))
        for path in [ROOT/"aura",*ROOT.glob("W[0-6]_ACCEPTANCE.md")]:
            shutil.copy2(path,root/path.name)
        (root/"w7").symlink_to(ROOT/"w7",target_is_directory=True)
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1",PYTHONPATH=str(root))
        return subprocess.run([sys.executable,"-B","-m",*sys.argv[1:]],cwd=root,env=env).returncode


if __name__=="__main__":
    raise SystemExit(main())
