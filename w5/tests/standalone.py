"""Execute a copied ELF as the only file in its directory. Exercise the laboratory failure path."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w4.codegen import validate_artifact
from w4.wire import read_mir
from w5.support import bounded, sha


def run():
    program=ROOT/"w5/artifacts/programs/J-errors/J-errors"
    evidence=Path(str(program)+".build")
    with tempfile.TemporaryDirectory(prefix="w5-alone-") as temp:
        folder=Path(temp)
        copied=folder/"app"
        shutil.copyfile(program,copied)
        copied.chmod(0o755)
        assert list(folder.iterdir())==[copied]
        def execute(close=False):
            return subprocess.run([copied],cwd=folder,env={},capture_output=True,stdin=subprocess.DEVNULL,
                                  preexec_fn=(lambda:os.close(1)) if close else None,timeout=5)
        good=execute()
        closed=execute(True)
        assert (good.returncode,good.stdout,good.stderr)==(43,b"O\0U\0B\0",b"")
        assert (closed.returncode,closed.stdout,closed.stderr)==(74,b"",b"")
        # Keep GNU tools visible, remove only the additional qualified W4 decoder from discovery.
        for name in ("as","ld","objdump","nm","objcopy","readelf"):
            (folder/name).symlink_to(shutil.which(name))
        with patch.dict(os.environ,{"PATH":str(folder)}):
            verdict=validate_artifact(bounded(evidence/"module.o"),read_mir(evidence/"module.mir"))
        assert (verdict["status"],verdict["diagnostic"]["code"])==("Unknown","InvalidEvidence")
        return {"status":"Accepted","programSHA256":sha(bounded(copied)),"executionDirectoryFiles":["app"],
                "environment":{},"good":{"exit":43,"stdoutHex":good.stdout.hex(),"stderrHex":""},
                "closedStdout":{"exit":74,"stdoutHex":"","stderrHex":""},"w4WithoutSecondDecoder":verdict}


if __name__=="__main__":
    evidence=run()
    (ROOT/"w5/tests/standalone-results.json").write_text(json.dumps(evidence,indent=2)+"\n")
    print(evidence["status"])
