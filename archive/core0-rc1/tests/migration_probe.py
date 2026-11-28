"""Small W8 bootstrap probe on Linux; build products live only in a temporary directory."""
import json
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "w5/examples/F-modules.cj1"


def probe():
    history = json.loads((ROOT / "w7/results/historical.json").read_bytes())["rows"]["F-modules"]
    with tempfile.TemporaryDirectory(prefix="aura-bootstrap-probe-") as work:
        image = Path(work) / "program"
        for command in ("build", "validate"):
            result = subprocess.run(["sh", "aura-core0", command, SOURCE, "--output", str(image)],
                                    cwd=ROOT, capture_output=True, timeout=205)
            if result.returncode:
                raise RuntimeError((command, result.returncode, result.stdout, result.stderr))
            report = json.loads(result.stdout)
            if report["status"] != "Accepted" or report["artifactHash"] != history["artifactHash"]:
                raise ValueError(f"{command} differs from pinned W7")
        full = json.loads(Path(str(image) + ".w7.json").read_bytes())
        if full["buildID"] != history["buildID"] or full["revision"] != history["revision"]:
            raise ValueError("different build or revision")
        if set(full["stages"].values()) != {"Accepted"} or len(full["stages"]) != 8:
            raise ValueError("incomplete independent validation")
        if full["observed"] != {"exitCode":109, "stdoutHex":"", "stderrHex":"", "packetsHex":[]}:
            raise ValueError("unexpected native observation")
        return {"source":SOURCE, "environment":platform.freedesktop_os_release()["PRETTY_NAME"],
                "machine":platform.machine(), "kernel":platform.release(), "python":platform.python_version(),
                "originalValidationID":history["validationID"], "newValidation":full}


if __name__ == "__main__":
    json.dump(probe(), sys.stdout, sort_keys=True, separators=(",", ":"))
