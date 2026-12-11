"""SH2 T6: authorization is decided outside the candidate and binds the executed bytes."""
import argparse
from copy import deepcopy
import errno
import fcntl
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from frontend import Diagnostic
from publication import canonical, digest
from sh2_admission import ROLE, admitted_component, trusted_authority


def asserted(condition, name):
    if not condition:
        raise AssertionError(name)


def invoke_probe(fd):
    words = (1397248562,1,16,16,8,0,0x1020304050607080,1397248564)
    wire = struct.pack("<8Q", *words)
    result = subprocess.run([f"/proc/self/fd/{fd}"], input=wire, capture_output=True,
                            pass_fds=(fd,), timeout=15)
    expected = struct.pack("<6Q",1397248563,1,8,0,words[6],1397248565)
    asserted(result.returncode == 0 and result.stdout == expected and not result.stderr, result)
    return {"inputHash":digest(wire), "responseHash":digest(result.stdout), "exit":result.returncode}


def denied(path, field, role=ROLE):
    presented = {suffix or "ELF":digest(Path(str(path)+suffix).read_bytes())
                 for suffix in ("", ".manifest.json", ".sh2.json")}
    try:
        with admitted_component(path, role):
            raise AssertionError("candidate admitted for " + field)
    except Diagnostic as exc:
        asserted((exc.code, exc.stage, exc.detail) == ("ComponentAdmission","bootstrap",field), exc.detail)
        return {"expectedField":field, "code":exc.code, "stage":exc.stage, "actualField":exc.detail,
                "executed":False, "input":presented, "requestedRole":role}


def admission(component, work):
    policy = trusted_authority()
    claim = json.loads(Path(str(component)+".sh2.json").read_bytes())
    manifest_raw = Path(str(component)+".manifest.json").read_bytes()
    target = work/"probe"
    manifest = Path(str(target)+".manifest.json")
    descriptor = Path(str(target)+".sh2.json")
    original = component.read_bytes()
    changed = original[:-1] + bytes([original[-1] ^ 1])
    target.write_bytes(original)
    descriptor.write_bytes(canonical(claim) + b"\n")
    manifest.write_bytes(manifest_raw)
    faults = {}
    with admitted_component(target) as (fd, authority):
        asserted(authority == policy and digest(os.pread(fd,len(original),0)) == policy["elfHash"], "admitted fd")
        # Replace the name before exec, and try to modify the already admitted handle.
        target.write_bytes(changed)
        try:
            os.pwrite(fd,b"?",0)
            raise AssertionError("sealed memfd was writable")
        except OSError as exc:
            asserted(exc.errno == errno.EPERM, exc)
        positive = invoke_probe(fd)
        positive["seals"] = fcntl.fcntl(fd,fcntl.F_GET_SEALS)
    faults["changedImage"] = denied(target, "elfHash")
    faults["wrongRequestedRole"] = denied(component, "role", "compiler")
    bogus = deepcopy(json.loads(manifest_raw))
    bogus["artifactHash"] = digest(changed)
    del bogus["buildID"]
    bogus["buildID"] = digest(b"aura:core1-program:build:1\0" + canonical(bogus))
    manifest.write_bytes(canonical(bogus))
    faults["rehashedManifest"] = denied(target, "manifestHash")
    manufactured = {**claim,"buildID":bogus["buildID"],"elfHash":bogus["artifactHash"],
                    "manifestHash":digest(manifest.read_bytes())}
    descriptor.write_bytes(canonical(manufactured) + b"\n")
    faults["rehashedManifestAndClaim"] = denied(target, "buildID")
    manifest.write_bytes(manifest_raw)
    target.write_bytes(original)
    other_digest = digest(b"other independently published artifact")
    changes = {"parent":{**claim["parent"], "git":"d"*40}, "sources":{name:other_digest for name in claim["sources"]},
               "role":"compiler", "abi":"linux-sysv-amd64.aura-core1/2", "profile":{**claim["profile"], "version":2},
               "target":"linux-aarch64", "interface":"AURA.SH2.ModuleProbe/2", "tools":{**claim["tools"],"ld":other_digest},
               "buildID":other_digest, "provenance":other_digest}
    for field, value in changes.items():
        row = {**claim,field:value}
        descriptor.write_bytes(canonical(row) + b"\n")
        faults[field] = denied(target, field)
    for label, key in (("alternativeVerifier","source"),("alternativeVerificationReceipt","result")):
        row = deepcopy(claim)
        row["verifier"][key] = ("candidate/verify.py" if key == "source" else
                                {**row["verifier"]["result"], "root":other_digest})
        descriptor.write_bytes(canonical(row) + b"\n")
        faults[label] = denied(target,"verifier")
    descriptor.write_bytes(canonical(claim) + b"\n")
    alternate = work/"alternate"
    alternate.write_bytes(changed)
    link = work/"indirection"
    link.symlink_to(target)
    for suffix in (".manifest.json",".sh2.json"):
        Path(str(link)+suffix).symlink_to(Path(str(target)+suffix))
    with admitted_component(link) as (fd,_):
        next_link = work/"next-link"
        next_link.symlink_to(alternate)
        os.replace(next_link, link)
        swapped = invoke_probe(fd)
    faults["subsequentLinkResolution"] = denied(link, "elfHash")
    src = ROOT/"native/sh2-module-probe/project.cj1"
    proc = subprocess.run(["sh",ROOT/"aura","build",src,"--output",work/"wrong-compiler","--compiler",target],
                          capture_output=True, timeout=120)
    result = json.loads(proc.stdout)
    asserted(proc.returncode == 1 and not result["published"] and result["diagnostics"][0]["code"] == "CompilerIdentity",
             result)
    faults["ordinaryCompilerRole"] = {"code":"CompilerIdentity","exit":proc.returncode,"published":False}
    with admitted_component(target) as (fd,_):
        restored = invoke_probe(fd)
    return {"format":"AURA.SH2.T6/1", "authorityID":policy["admissionID"], "elfHash":policy["elfHash"],
            "expected":"Only owner-approved probe bytes execute for the module-control role",
            "successAfterFileMutation":positive, "successAfterLinkSwap":swapped, "faults":faults,
            "explicitRecovery":restored}


def recovery(work):
    target = work/"restored-r9"
    cmd = ["sh",ROOT/"aura","build-compiler","--output",target]
    run = subprocess.run(cmd, capture_output=True, timeout=1800)
    data = json.loads(run.stdout)
    accepted = json.loads((ROOT/"evidence/core1/r9-compiler.manifest.json").read_bytes())
    asserted(run.returncode == 0 and data["status"] == "Accepted" and data["published"], data)
    rebuilt = data["localRebuild"]
    asserted(rebuilt["artifactHash"] == data["artifactHash"] == digest(target.read_bytes()) == accepted["artifactHash"]
             and data["buildID"] == accepted["buildID"] and
             rebuilt["verifiedUnits"] == sorted(accepted["unitReceipts"]), data)
    proc = subprocess.run([target,"--version"], capture_output=True, timeout=10, check=True)
    return {"command":["sh","aura","build-compiler","--output","$RECOVERED_R9"],"exit":run.returncode,
            "localRebuild":rebuilt, "publishedFrom":"evidence/core1/r9-products.zip",
            "archiveBuildID":data["buildID"],"elfHash":data["artifactHash"],
            "version":proc.stdout.decode().strip()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--r9",action="store_true",help="also run the historical rebuild and restore its archive")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sh2-admission-test-") as tmp:
        report = admission(args.component,Path(tmp))
        if args.r9:
            report["historicalRecovery"] = recovery(Path(tmp))
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_bytes(canonical(report)+b"\n")
    print("SH2 admission controls passed.")
