"""Verify the archived Git tree, W8.10 release seals and one recovered build."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "archive/core0-rc1"
RELEASE = ARCHIVE / "evidence/bootstrap/w8.10"
BASE = "e02bfc00b1d02cf99e574301dfcb4d2d6d1eaad3"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def git(*args, stdin=None):
    return subprocess.run(["git", "-C", ROOT, *args], input=stdin, capture_output=True,
                          check=True).stdout


def tree(rev):
    rows = {}
    for record in git("ls-tree", "-rz", rev).split(b"\0"):
        if record:
            header, path = record.split(b"\t", 1)
            mode, kind, oid = header.decode("ascii").split()
            require(kind == "blob", f"non-file entry {path!r}")
            rows[path.decode("utf-8")] = (mode, oid)
    return rows


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def inventory():
    git("merge-base", "--is-ancestor", BASE, "HEAD")
    original = {key: value for key, value in tree(BASE).items() if not key.startswith("archive/")}
    restored = tree("HEAD:archive/core0-rc1")
    require(original == restored, "archive does not match all frozen Git paths, blobs and modes")
    selected = b"".join(b"archive/core0-rc1/" + p.encode("utf-8") + b"\0" for p in original)
    fields = git("check-attr", "-z", "--stdin", "text", stdin=selected).split(b"\0")
    charset = {fields[i].decode().removeprefix("archive/core0-rc1/"): fields[i+2]
               for i in range(0, len(fields)-1, 3)}
    digest = hashlib.sha256()
    for name, (mode, expected) in sorted(original.items()):
        path = ARCHIVE/name
        require(path.is_file() and not path.is_symlink(), f"missing archive file {name}")
        data = path.read_bytes()
        if blob(data) != expected and charset[name] in (b"auto", b"set"):
            data = data.replace(b"\r\n", b"\n")
        require(blob(data) == expected, f"modified archive file {name}")
        digest.update(mode.encode() + b"\0" + name.encode() + b"\0" + hashlib.sha256(data).digest())
    return {"baseGitCommit": BASE, "archiveTree": git("rev-parse","HEAD:archive/core0-rc1").decode().strip(),
            "paths": len(restored), "identicalGitBlobsAndModes": True, "baseIsAncestor": True,
            "inventorySHA256": digest.hexdigest(), "inventoryEncoding": "sorted path: mode NUL path NUL SHA256(Git blob contents)"}


def release():
    sealed = {}
    for row in (RELEASE/"SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, name = row.split("  ", 1)
        require(Path(name).name == name and name not in sealed, f"invalid release member {name}")
        require(hashlib.sha256((RELEASE/name).read_bytes()).hexdigest() == expected,
                f"release SHA-256 mismatch: {name}")
        sealed[name] = expected
    compiler = json.loads((RELEASE/"aura-stage2.manifest.json").read_bytes())
    require(compiler["artifactHash"] == "sha256:"+sealed["aura-stage2"], "Stage 2 identity mismatch")
    replay = json.loads((RELEASE/"reproducibility.json").read_bytes())
    require(replay["status"] == "Accepted" and replay["ELFBytesIdentical"] and replay["manifestBytesIdentical"],
            "missing W8.10 acceptance")
    return {"files": len(sealed), "sha256sums": sha((RELEASE/"SHA256SUMS").read_bytes()),
            "stage0BuildID": compiler["stage0BuildID"], "stage1": sealed["aura-stage1"],
            "stage2": sealed["aura-stage2"], "stage2BuildID": compiler["buildID"],
            "stage2Manifest": sealed["aura-stage2.manifest.json"], "w810NativeObjects": replay["units"]}


def verify_bootstrap_inputs():
    # The archived checkers and the exact source snapshot must see the
    # historical install root. Send the probe on stdin from the Core1 checkout.
    probe = """\
import json
from pathlib import Path
from zipfile import ZipFile
from native.stage2 import build, identity, retry

root = Path.cwd()
release = root / 'evidence/bootstrap/w8.10'
source = root / 'build/source'
with ZipFile(release / 'compiler-source.zip') as archive:
    archive.extractall(source)
producer = identity.compiler_release(release / 'aura-stage1')
snapshot, projects, _, _, units = build.snapshot(source, producer)
partition = json.loads((release / 'physical-partition.json').read_bytes())
selected = retry.physical_units(snapshot, projects, units, partition)
release_record = json.loads((release / 'reproducibility.json').read_bytes())
if snapshot['snapshotID'] != release_record['sourceSnapshotID'] or len(selected) != release_record['units']:
    raise ValueError('recovered bootstrap inputs differ from accepted release')
print(json.dumps(dict(installRoot=str(root), sourceSnapshotID=snapshot['snapshotID'],
                      sourceCommit=snapshot['gitRevision'], partitionID=partition['partitionID'],
                      logicalUnits=len(units), physicalUnits=len(selected))))
"""
    with tempfile.TemporaryDirectory(prefix="aura-core0-bootstrap-") as scratch:
        cmd = ["sh", ROOT / "tools/core0-replay", scratch, "python3", "-B", "-"]
        run = subprocess.run(cmd, input=probe, capture_output=True, text=True, timeout=180)
        require(run.returncode == 0, f"bootstrap input recovery failed: {run.stderr}")
        return json.loads(run.stdout)


def recover():
    launcher = ["sh", str(ROOT/"tools/core0-stage2")]
    version = subprocess.check_output([*launcher, "--version"], text=True).strip()
    require(version == "aura-stage2 W8.10 linux-x64 core0", "unexpected Stage 2 version")
    source = ARCHIVE/"native/stage2/examples/modules.cj1"
    expected = json.loads((RELEASE/"stage2-programs.json").read_bytes())["programs"]["modules"]
    with tempfile.TemporaryDirectory(prefix="aura-core0-recovery-") as temporary:
        output = Path(temporary)/"modules"
        p = subprocess.run([*launcher,"build",source,"--output",output,"--clean"],
                           capture_output=True, cwd=ROOT, timeout=600)
        require(p.returncode == 0, f"Stage 2 exited {p.returncode}: {p.stdout!r} {p.stderr!r}")
        driver = json.loads(p.stdout)
        require(driver["status"] == "Accepted" and driver["reused"] == [] and
                driver["compiler"]["artifactHash"] == sha((RELEASE/"aura-stage2").read_bytes()),
                "recovery requires a cold build by the archived Stage 2")
        for key in ("buildID","validationID"):
            require(driver[key] == expected[key], f"recovery {key} mismatch")
        run = subprocess.run([output], capture_output=True, timeout=10)
        require((run.returncode,run.stdout.hex(),run.stderr.hex()) ==
                (expected["exitCode"],expected["stdoutHex"],expected["stderrHex"]), "runtime mismatch")
        files = 0
        with ZipFile(RELEASE/"qualification-programs.zip") as z:
            for name in z.namelist():
                if name in ("stage2/modules","stage2/modules.manifest.json") or name.startswith("stage2/modules.build/"):
                    artifact = Path(temporary)/name.removeprefix("stage2/")
                    require(artifact.read_bytes() == z.read(name), f"recovered W8.10 bytes differ: {name}")
                    files += 1
        manifest = output.with_suffix(".manifest.json")
        require(sha(output.read_bytes())==expected["elfHash"] and sha(manifest.read_bytes())==expected["manifest"],
                "recovered output digest mismatch")
        return {"version": version, "project": driver["project"], "revision": driver["revision"],
                "source": sha(source.read_bytes()), "reused": driver["reused"], "buildID": driver["buildID"],
                "validationID": driver["validationID"], "identicalW810Artifacts": files,
                "elf": expected["elfHash"], "manifest": expected["manifest"],
                "exitCode": run.returncode, "stdoutHex": run.stdout.hex(), "stderrHex": run.stderr.hex(),
                "adapterAudit": driver["adapterAudit"]}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--recover", action="store_true", help="also rebuild and execute the original W8.10 modules example")
    p.add_argument("--evidence", type=Path, help="write an additional JSON copy outside the archive")
    args = p.parse_args()
    result = {"format": "AURA.Core0Archive/1", "inventory": inventory(), "release": release()}
    if args.recover:
        result["bootstrapInputRecovery"] = verify_bootstrap_inputs()
        result["recovery"] = recover()
    result["status"] = "Accepted"
    data = json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.evidence:
        target = args.evidence.resolve()
        require(not target.is_relative_to(ARCHIVE.resolve()), "choose an evidence path outside the frozen archive")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")
    print(data, end="")
