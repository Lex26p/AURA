"""Measure SH2's directory-descriptor refusal in an isolated Linux process."""
import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
BASE = "dc000e258d002328c209e8034fccf2315a6e2fd7"


def measure(tree, work, expected, probe):
    sys.path.insert(0,str(tree/"native/core1-compiler"))
    from frontend import Diagnostic
    from sh2_admission import admitted_component
    path = work/"bad-probe"
    Path(str(path)+".sh2.json").mkdir()
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(100):
        try:
            with admitted_component(path):
                raise AssertionError("directory admitted as descriptor")
        except Diagnostic as exc:
            assert (exc.code,exc.stage,exc.detail) == ("ComponentAdmission","bootstrap","descriptor"), exc
    after = len(os.listdir("/proc/self/fd"))
    assert after-before == expected, (before,after,expected)
    result = {"attempts":100,"accepted":0,"code":"ComponentAdmission","stage":"bootstrap","field":"descriptor",
              "before":before,"after":after,"expectedChange":expected,"actualChange":after-before}
    if probe:
        # A regular input can also fail while constructing its file object. Only the descriptor
        # file is affected so this goes through the normal owner policy checks first.
        original_fdopen = os.fdopen
        refused_name = os.path.realpath(str(probe)+".sh2.json")
        def faulty_fdopen(fd,*args,**kwargs):
            if os.readlink(f"/proc/self/fd/{fd}") == refused_name:
                raise OSError("file object creation refused")
            return original_fdopen(fd,*args,**kwargs)
        with patch.object(os,"fdopen",faulty_fdopen):
            try:
                with admitted_component(probe):
                    raise AssertionError("descriptor unexpectedly opened")
            except Diagnostic as exc:
                assert (exc.code,exc.detail) == ("ComponentAdmission","descriptor")
        assert len(os.listdir("/proc/self/fd")) == after
        result["fdopenFailureChange"] = 0
        # The public name, its manifest and its descriptor must still pass real SH2 admission.
        with admitted_component(probe) as (fd, authority):
            assert os.pread(fd,4,0) == b"\x7fELF"
            result["nextValid"] = authority["admissionID"]
        assert len(os.listdir("/proc/self/fd")) == after
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--historical",action="store_true")
    mode.add_argument("--probe",type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sh3-fd-") as directory:
        work = Path(directory)
        tree = ROOT
        if args.historical:
            tree = work/"archived"
            paths = ["native/core1-compiler/"+f for f in ("sh2_admission.py","publication.py","frontend.py")]
            archive = subprocess.check_output(["git","archive",BASE,*paths,"manifests/sh2-admission.json"],cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
                bundle.extractall(tree,filter="data")
        print(json.dumps(measure(tree,work,100 if args.historical else 0,args.probe),sort_keys=True))
