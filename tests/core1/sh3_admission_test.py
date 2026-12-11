"""SH3 T1 and T6 through the production admission path and the sealed Linux executable."""
import argparse
from copy import deepcopy
import errno
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from frontend import Diagnostic
from publication import canonical, digest
from sh3_admission import ROLE, admitted_component, trusted_authority
import sh2_admission
import sh3_admission


def invoke(fd):
    # Hand-written wire transcript for module x with empty namespaces and no definitions.
    request = struct.pack("<13Q",1397248817,1,4096,0,0,1,120,0,0,0,0,0,1397248819)
    expected = struct.pack("<12Q",1397248818,1,1,120,0,0,0,0,0,1397248820,0,2**64-1)
    p = subprocess.run([f"/proc/self/fd/{fd}"],input=request,capture_output=True,env={},cwd="/",
                       pass_fds=(fd,),timeout=20)
    assert p.returncode == 0 and p.stdout == expected and not p.stderr, (p.returncode,p.stdout,p.stderr)
    return {"exit":p.returncode,"inputSHA":digest(request),"expectedSHA":digest(expected),"actualSHA":digest(p.stdout)}


def refused(path, field, role=ROLE):
    try:
        with admitted_component(path,role):
            raise AssertionError("an invalid participant was admitted")
    except Diagnostic as exc:
        assert (exc.code,exc.stage,exc.detail) == ("ComponentAdmission","bootstrap",field), exc.detail
        return {"expectedField":field,"actualField":exc.detail,"code":exc.code,"stage":exc.stage,"executed":False}


def test(work, component, probe):
    authority = trusted_authority()
    claim = json.loads(Path(str(component)+".sh3.json").read_bytes())
    target = work/"indexer"
    manifest = Path(str(target)+".manifest.json")
    descriptor = Path(str(target)+".sh3.json")
    original = component.read_bytes()
    old_manifest = Path(str(component)+".manifest.json").read_bytes()
    def declare(value):
        descriptor.write_bytes(canonical(value)+b"\n")
    declare(claim)
    target.write_bytes(original)
    manifest.write_bytes(old_manifest)
    with admitted_component(target) as (fd,received):
        assert received == authority and digest(os.pread(fd,len(original),0)) == authority["elfHash"]
        success = invoke(fd)
    # Substitution after the final check: a new lookup sees different bytes, the admitted fd still executes x.
    alternative = work/"changed"
    alternative.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    target.unlink()
    target.symlink_to(component)
    with admitted_component(target) as (fd,_):
        next_path = work/"next-link"
        next_path.symlink_to(alternative)
        os.replace(next_path,target)
        try:
            os.pwrite(fd,b"?",0)
        except OSError as exc:
            assert exc.errno == errno.EPERM, exc
        else:
            raise AssertionError("admitted image was writable")
        swapped = invoke(fd)
        assert success == swapped
    faults = {"changedELF":refused(target,"elfHash")}
    revoked = work/"empty-policy.json"
    revoked.write_bytes(b"{}")
    for label, owner, path in (("currentIndexPolicy",sh3_admission,component),
                               ("currentProbePolicy",sh2_admission,probe)):
        handle = owner.admitted_component(path)
        with patch.object(owner,"POLICY",revoked):
            try:
                with handle:
                    raise AssertionError("admission reused a policy read before entering the context")
            except Diagnostic as exc:
                assert (exc.code,exc.detail) == ("ComponentAdmission","ownerPolicy")
                faults[label] = {"expectedField":"ownerPolicy","actualField":exc.detail,"executed":False}
    replacement = json.loads(old_manifest)
    del replacement["buildID"]
    replacement["artifactHash"] = digest(alternative.read_bytes())
    replacement["buildID"] = digest(b"aura:core1-program:build:1\0"+canonical(replacement))
    manifest.write_bytes(canonical(replacement))
    faults["rehashedManifest"] = refused(target,"manifestHash")
    forged = deepcopy(claim)
    forged.update(elfHash=replacement["artifactHash"],buildID=replacement["buildID"],
                  manifestHash=digest(manifest.read_bytes()))
    forged["verifier"]["result"].update(buildID=forged["buildID"],artifactHash=forged["elfHash"])
    declare(forged)
    faults["rehashedClaimAndReceipt"] = refused(target,"buildID")
    manifest.write_bytes(old_manifest)
    target.unlink()
    target.symlink_to(component)
    other = digest(b"different owner material")
    for field, value in {
        "role":"sh2.module-control/1", "format":"AURA.SH3.SuccessorAdmission/2", "interface":"AURA.SH3.DefinitionIndex/2",
        "parent":{**claim["parent"],"git":"0"*40}, "sources":{k:other for k in claim["sources"]},
        "abi":"foreign", "profile":{**claim["profile"],"version":2}, "target":"other",
        "tools":{**claim["tools"],"cc":other}, "provenance":other
    }.items():
        declare({**claim,field:value})
        faults[field] = refused(target,field)
    for label, field, value in (("alternativeVerifier","source","own/check.py"),
                                ("alternativeReceipt","result",{**claim["verifier"]["result"],"root":other})):
        declare({**claim,"verifier":{**claim["verifier"],field:value}})
        faults[label] = refused(target,"verifier")
    faults["otherRole"] = refused(component,"role","compiler")
    # A genuine SH2 probe is both a different trusted role and a different executable.
    faults["probeWithoutIndexClaim"] = refused(probe,"descriptor")
    declare(json.loads(Path(str(probe)+".sh2.json").read_bytes()))
    faults["probeWithOwnClaim"] = refused(target,"buildID")
    declare(claim)
    target.unlink()
    target.symlink_to(probe)
    faults["probeAsIndexELF"] = refused(target,"elfHash")
    target.unlink()
    target.symlink_to(component)
    source = ROOT/"native/sh3-definition-index/project.cj1"
    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_SH")}
    p = subprocess.run(["sh",ROOT/"aura","build",source,"--output",work/"wrong-compiler","--compiler",component],
                       env=env,capture_output=True,timeout=180)
    row = json.loads(p.stdout)
    assert p.returncode == 1 and not row["published"] and row["diagnostics"][0]["code"] == "CompilerIdentity", row
    faults["fullCompiler"] = {"expected":"CompilerIdentity","actual":row["diagnostics"][0]["code"],"exit":p.returncode}
    with admitted_component(target) as (fd,_):
        restored = invoke(fd)
    fd_test = ROOT/"tests/core1/sh3_fd_observation.py"
    counts = {}
    for name,args in (("baseline",["--historical"]),("fixed",["--probe",probe])):
        cmd = [sys.executable,"-B",fd_test,*args]
        data = subprocess.run(cmd,capture_output=True,check=True,timeout=120)
        counts[name] = {**json.loads(data.stdout),"exit":data.returncode}
    return {"format":"AURA.SH3.TrustQualification/1","fdRefusals":counts,
            "role":ROLE,"admissionID":authority["admissionID"],"buildID":authority["buildID"],
            "elfHash":authority["elfHash"],"verifierRoot":authority["verifier"]["result"]["root"],
            "accepted":success,"swappedAndSealed":swapped,"faults":faults,"explicitRecovery":restored}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--sh2-component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="sh3-trust-") as directory:
        report = test(Path(directory),args.component.absolute(),args.sh2_component.absolute())
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_bytes(canonical(report)+b"\n")
    print("SH3 T1/fd and T6 admission passed.")
