"""Pin and exercise the exact W8.9 ELF and a real, indivisible compiler definition."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from native.stage1.build import tasks
from native.stage1.identity import compiler_release
from native.stage1.project import load
from w5.support import sha


def run():
    binary = ROOT / "evidence/bootstrap/w8.9/aura-stage1"
    manifest = binary.with_name(binary.name + ".manifest.json")
    compiler = compiler_release(binary)
    receipt = json.loads(manifest.read_bytes())
    sources, project, _ = load()
    assert (project["revisionID"],project["revision"]["root"]) == (compiler["revision"],compiler["root"])
    unit, = (u for u in tasks(sources,project) if u[0] == "frontend" and u[4] == ["valueToken"])
    assert sha(unit[3]) in {r["source"] for r in receipt["compilerUnits"]}
    version = subprocess.run([binary,"--version"],capture_output=True,check=True).stdout.decode().strip()
    with TemporaryDirectory() as work:
        source, output = Path(work)/"valueToken.cj1", Path(work)/"program"
        source.write_bytes(unit[3])
        attempt = subprocess.run([binary,"build",source,"--output",output],capture_output=True,timeout=220)
        result = json.loads(attempt.stdout)
        assert result["compiler"] == compiler
        error, = result["diagnostics"]
        assert attempt.returncode != 0 and error["stage"] == "frontend"
        assert error["code"] in ("ResourceLimit","ResourceLimitExceeded") and not output.exists()
    git = subprocess.check_output(["git","log","-1","--format=%H","--",str(binary.relative_to(ROOT))],
                                  cwd=ROOT,text=True).strip()
    return {"gitRevision":git,"project":project["project"]["id"],"compiler":compiler,"version":version,
            "manifestSHA256":sha(manifest.read_bytes()),"components":receipt["componentHashes"],
            "stage0InputsHash":compiler["stage0BuildID"],"target":receipt["targetProfile"],
            "attempt":{"definition":"valueToken","sourceBytes":len(unit[3]),"sourceHash":sha(unit[3]),
                       "exit":attempt.returncode,"lastAccepted":result["lastAccepted"],"diagnostic":error}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    args = parser.parse_args()
    record = run()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(record,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(record["version"],record["attempt"],flush=True)
