"""Build the R7 adapter with the system C toolchain and run its public ABI in Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ["runtime/system.h", "runtime/system.c", "tests/core1/system_native_contracts.c"]
FAULT_SOURCE = "tests/core1/system_unmap_test.c"
EXPECTED = {"null":1, "type":2, "alignment":3, "provenance":4, "stale":5, "space":6,
            "linux-enoent":2, "unknown-op":19, "mmio-width":11, "mmio-alignment":3,
            "dma-conflict":12, "dma-release":12, "irq-context":16, "resources-closed":0}


def sha(path):
    return "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()


def run(output, compiler, flags, name):
    elf = output / name
    build = [compiler, "-std=c11", *flags, "-Wall", "-Wextra", "-Werror", "-pthread",
             "-fno-pie", "-no-pie"]
    subprocess.run([*build,*[ROOT/s for s in SOURCES[1:]],"-o",elf], check=True)
    fault_elf = output / (name+"-unmap")
    subprocess.run([*build,ROOT/FAULT_SOURCE,"-o",fault_elf],check=True)
    with tempfile.TemporaryDirectory(dir=output) as d:
        path = Path(d)
        proc = subprocess.run([elf], cwd=path, capture_output=True, timeout=15)
        if proc.returncode or proc.stderr:
            raise RuntimeError(f"native test exit {proc.returncode}: {proc.stderr.decode()}")
        if (path/"round-trip.bin").read_bytes()!=b"a" or {p.name for p in path.iterdir()}!={"round-trip.bin"}:
            raise ValueError("unexpected test file contents")
        observations = {}
        for line in proc.stdout.decode().splitlines():
            label, resource, actual = line.split()
            if label in observations or EXPECTED[label]!=int(actual):
                raise ValueError(line)
            observations[label] = {"resource":int(resource),"value":int(actual)}
        if EXPECTED.keys()!=observations.keys():
            raise ValueError("incomplete native evidence")
        child = subprocess.run([elf, "exit"], cwd=path, capture_output=True, timeout=15)
        if child.returncode!=43 or child.stdout or child.stderr:
            raise ValueError("direct process termination")
        fault = subprocess.run([fault_elf], cwd=path, capture_output=True, timeout=15, check=True)
        unmap = json.loads(fault.stdout)
        if fault.stderr or unmap!={"initialErrno":38,"retryErrno":38,"revoked":True,
                                   "kernelMappingReleased":True,"unmapCalls":3}:
            raise ValueError("unmap error, revocation, or shutdown cleanup")
    return {"compiler":subprocess.check_output([compiler,"--version"],text=True).splitlines()[0],
            "flags":build[1:], "elf":sha(elf), "exit":proc.returncode, "directExit":child.returncode,
            "unmapFailure":{"elf":sha(fault_elf),"injection":"unavailable syscall",**unmap},
            "observations":observations}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=ROOT/"build/core1/r7")
    parser.add_argument("--report",type=Path)
    parser.add_argument("--sanitize",action="store_true")
    args=parser.parse_args()
    if platform.system()!="Linux" or platform.machine()!="x86_64":
        parser.error("system/1 tests require Linux x86-64")
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=True)
    result={"format":"AURA.Core1.SystemNative/1","target":"linux-x64","pass":True,
            "sources":{s:sha(ROOT/s) for s in [*SOURCES,FAULT_SOURCE]},
            "native":run(output,os.environ.get("CC","cc"),["-O2"],"system-native")}
    if args.sanitize:
        result["sanitizers"]=run(output,"clang",["-O1","-g","-fsanitize=address,undefined",
                                "-fno-sanitize-recover=all"],"system-sanitized")
    report=args.report or output/"system-native.json"
    report.parent.mkdir(parents=True,exist_ok=True)
    report.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(f"Accepted: {len(EXPECTED)} native observations, exit_group=43, munmap recovery, report={report}")


if __name__=="__main__":
    main()
