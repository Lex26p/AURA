"""Exercise provider selection and negative diagnostics through the bounded compiler command."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def invoke(args, rc):
    proc = subprocess.run(["sh","./aura-core0",*map(str,args)], cwd=ROOT,
                          capture_output=True, timeout=200)
    if proc.returncode != rc:
        raise ValueError((args,proc.returncode,proc.stdout[-1300:],proc.stderr[-500:]))
    return json.loads(proc.stdout)


def run(stage, artifact=None):
    rows = []
    invalid = stage/"bad.cj1"
    invalid.write_bytes(b'{"invalid":')
    base = ["build",invalid,"--output",stage/"unused"]
    for label, flags in (
        ("unknown-mode",["--frontend","wrong"]),
        ("duplicate-alias",["--frontend=native","--frontend-implementation","native"]),
        ("unknown-option",["--frontend-test","1"]),
        ("invalid-mixed-options",["--cj1-log",stage/"unexpected.jsonl","--frontend","bootstrap"]),
    ):
        report = invoke([*base,*flags],1)
        if (report["status"],report["code"]) != ("Rejected","InvalidConfiguration"):
            raise ValueError(report)
        rows.append({"case":label,"exit":1,"code":report["code"]})
    for mode in (("bootstrap","native","compare") if artifact else ("bootstrap",)):
        report = invoke([*base,"--frontend",mode],1)
        code = report["diagnostic"]["code"]
        if report["status"] != "Rejected" or code != "InvalidCJ1":
            raise ValueError(report)
        rows.append({"case":"invalid-cj1-"+mode,"exit":1,"code":code})
    if artifact:
        native_build = stage/"compiled-F"
        args = ["build",ROOT/"w5/examples/F-modules.cj1","--output",native_build,
                "--cj1-implementation","compare","--cj1-log",stage/"tokens.jsonl","--frontend","compare"]
        report = invoke(args,0)
        ck = report["cj1Provider"]
        expected = "sha256:"+hashlib.sha256(artifact.read_bytes()).hexdigest()
        if (report["status"] != "Accepted" or not report["frontendProvider"]["comparison"]["match"]
                or report["artifactHash"] != expected or native_build.read_bytes() != artifact.read_bytes()
                or ck["matches"] == 0 or ck["mismatches"] != 0 or report["observed"]["exitCode"] != 109):
            raise ValueError(report)
        rows.append({"case":"frontend-and-cj1-compare","exit":0,"artifactHash":report["artifactHash"],
                     "W6W7Stages":report["stages"],"frontend":report["frontendProvider"],
                     "matchedIntegerTokens":ck["matches"], "observed":report["observed"]})
    return {"status":"Accepted","trials":rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", type=Path, help="qualified F-modules ELF; also tests installed native image")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-frontend-options-") as work:
        report = run(Path(work),args.artifact.resolve() if args.artifact else None)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_bytes((json.dumps(report,indent=2)+"\n").encode())
    print(report["status"],len(report["trials"]),"compiler routing trials")
