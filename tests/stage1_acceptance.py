"""The Stage 1 integration campaign. Inputs are published independently of the compiler build."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from native.driver.compare import artifacts, build_symbol_only, observed
from native.stage1.identity import platform_inputs, stage1_build_id, validation_id
from w5.support import bounded, sha, wire


EXAMPLES = ROOT/"native/stage1/examples"
EXPECTED = {"arithmetic":(67,""), "loop":(22,""), "modules":(39,"2700"), "records":(54,"")}


def write(path, obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf8")


def measured(argv, env=None):
    with TemporaryFile() as out, TemporaryFile() as err:
        start = perf_counter()
        with subprocess.Popen(list(map(str,argv)),stdout=out,stderr=err,env=env) as proc:
            _, status, usage = os.wait4(proc.pid,0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        ms = round((perf_counter()-start)*1000,3)
        out.seek(0)
        err.seek(0)
        return proc.returncode,out.read(),err.read(),{"wallMs":ms,"peakKiB":usage.ru_maxrss}


def build(command,source,output,*,expected=0,env=None):
    rc, data, err, metrics = measured([*command,"--target","linux-x64","--profile","core0","--output",output],env)
    assert rc == expected, (command,rc,data,err)
    result = json.loads(data)
    if rc:
        assert result["status"] in ("Rejected","Unknown") and result["diagnostics"], result
        return result
    m = json.loads(Path(str(output)+".manifest.json").read_bytes())
    assert result["status"] == "Accepted" and result["artifactHash"] == m["artifactHash"] == sha(bounded(output))
    assert json.loads(source.read_bytes())["revisionID"] == m["revision"]
    return m,result,metrics


def success(binary,source,output,exit_code,stdout):
    m,result,stats = build([binary,"build",source],source,output)
    assert all(s == "Accepted" for s in result["stages"].values()), result
    audit = result["adapterAudit"]
    assert audit["pythonProducerCalls"] == audit["nativeLibraryLoads"] == 0
    assert m["components"]["stage1"]["artifactHash"] == sha(binary.read_bytes())
    rc, out, err, _ = measured([output])
    assert (rc,out.hex(),err) == (exit_code,stdout,b""), (rc,out,err)
    return {"sourceHash":sha(source.read_bytes()),"revision":m["revision"],"root":m["root"],
            "buildID":m["buildID"],"validationID":m["validationID"],"elfHash":m["artifactHash"],
            "elfBytes":output.stat().st_size,"exitCode":rc,"stdoutHex":out.hex(),"stderrHex":err.hex(),
            "stages":result["stages"],"metrics":stats,"adapterAudit":audit}


def compare_one(stage0,stage1):
    def read(p): return json.loads(Path(str(p)+".manifest.json").read_bytes())
    m0,m1 = read(stage0),read(stage1)
    assert all(m0[k] == m1[k] for k in ("project","revision","root","sourceHash"))
    a,b = artifacts(stage1,m1),artifacts(stage0,m0)
    assert a.keys() == b.keys()
    rows = {}
    for key in sorted(a):
        equal = a[key] == b[key]
        cause = "identical" if equal else "unknown"
        if not equal and key in ("elf","start.o") and build_symbol_only(a[key],b[key],m1["buildID"],m0["buildID"],key):
            cause = "build-id-symbol-only"
        assert cause != "unknown", (key,sha(a[key]),sha(b[key]))
        rows[key] = {"stage0":sha(b[key]),"stage1":sha(a[key]),"classification":cause}
    obs = observed(a["elf"])
    assert obs == observed(b["elf"])
    return {"statuses":["Accepted","Accepted"],"root":m1["root"],"revision":m1["revision"],
            "artifacts":rows,"observed":obs}


def changed_provenance(binary, receipt, source, work):
    # Keep the real ELF bytes. Rehash a changed origin through both manifest
    # digests. Its embedded BuildID must still reject this detached claim.
    with TemporaryDirectory(dir=work,prefix="origin-") as scratch:
        folder = Path(scratch)
        altered = folder/"compiler"
        altered.write_bytes(bounded(binary))
        altered.chmod(0o755)
        wrong = {**receipt,"revision":"sha256:"+"0"*64}
        wrong["buildID"] = stage1_build_id(wrong)
        wrong["validationID"] = validation_id(wrong)
        Path(str(altered)+".manifest.json").write_bytes(wire(wrong))
        output = folder/"program"
        report = build([altered,"build",source],source,output,expected=1)
        assert report["lastAccepted"] is None and report["stages"]["pin"] == "Rejected"
        assert report["diagnostics"][0]["code"] == "ProvenanceMismatch" and not output.exists()
        return {"status":report["status"],"code":report["diagnostics"][0]["code"],"stage":"pin",
                "originalBuildID":receipt["buildID"],"submittedBuildID":wrong["buildID"]}


def check_adapter_guard():
    import ctypes
    from native.stage1.guard import install
    from w2.semantic import compile_result
    from w3.api import build as oir
    from w4.api import build as mir
    from w5.support import Fault

    trace = install()
    blocked = []
    for operation in (compile_result,oir,mir,ctypes.CDLL):
        try:
            operation(None)
        except Fault as exc:
            assert exc.code == "ForbiddenProducer"
            blocked.append(operation.__module__+"."+operation.__name__)
        else:
            raise AssertionError("adapter allowed " + operation.__name__)
    assert trace["pythonProducerCalls"] == 3 and trace["nativeLibraryLoads"] == 1
    return {"blocked":blocked,"audit":trace}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=("inputs","bootstrap","qualify","guard"))
    parser.add_argument("--work",type=Path,default=ROOT/"build/w8.9")
    parser.add_argument("--compiler",type=Path)
    parser.add_argument("--evidence",type=Path)
    opts = parser.parse_args()
    if opts.mode == "guard":
        print(json.dumps(check_adapter_guard(),sort_keys=True))
        return
    work = opts.work.resolve()
    fixture = work/"inputs"
    fixture.mkdir(parents=True,exist_ok=True)
    for name in (*EXPECTED,"wrong-result"):
        path = fixture/(name+".cj1")
        data = bounded(EXAMPLES/path.name)
        if path.exists():
            assert bounded(path) == data
        else:
            path.write_bytes(data)
    invalid = fixture/"wrong-result.cj1"
    if opts.mode == "inputs":
        return
    if opts.mode == "bootstrap":
        results = {}
        for name in ("arithmetic","modules"):
            src = fixture/(name+".cj1")
            output = work/"bootstrap"/name
            m,r,stats = build(["sh",ROOT/"aura-core0","build",src,"--compiler","bootstrap"],src,output)
            results[name] = {"metrics":stats,"buildID":m["buildID"],"revision":m["revision"],"elfHash":r["artifactHash"]}
        write(work/"baseline.json",results)
        return
    binary = opts.compiler.resolve()
    receipt = json.loads(Path(str(binary)+".manifest.json").read_bytes())
    assert receipt["artifactHash"] == sha(binary.read_bytes()) and binary.read_bytes()[:4] == b"\x7fELF"
    assert validation_id(receipt) == receipt["validationID"] and stage1_build_id(receipt) == receipt["buildID"]
    assert receipt["platformInputs"] == platform_inputs()
    rc,stdout,err,stats = measured([binary,"--version"])
    assert rc == 0 and stdout and not err
    result = {"compiler":{"buildID":receipt["buildID"],"sourceRevision":receipt["revision"],
                          "elfHash":receipt["artifactHash"],"elfBytes":binary.stat().st_size,
                          "startup":stats,"version":stdout.decode().strip()},"programs":{}}
    for name,(code,stdout) in EXPECTED.items():
        result["programs"][name] = success(binary,fixture/(name+".cj1"),work/"stage1-apps"/name,code,stdout)
        print(name,code,flush=True)
    result["comparison"] = compare_one(work/"bootstrap/modules",work/"stage1-apps/modules")
    result["changedCompilerProvenance"] = changed_provenance(binary,receipt,fixture/"arithmetic.cj1",work)
    result["bootstrap"] = json.loads((work/"baseline.json").read_bytes())
    for name in result["bootstrap"]:
        assert result["bootstrap"][name]["revision"] == result["programs"][name]["revision"]
    for name,src,env,stage,code in (
        ("semantic",invalid,None,"semantic","TypeMismatch"),
        ("toolchain",fixture/"arithmetic.cj1",{**os.environ,"PATH":"/nonexistent-stage1-test"},"assemble","ToolIdentity")):
        out = work/"failures"/name
        r = build([binary,"build",src],src,out,expected=1,env=env)
        assert r["stages"][stage] == "Rejected" and r["diagnostics"][0]["code"] == code, r
        assert not out.exists() and not Path(str(out)+".manifest.json").exists()
        saved = json.loads(Path(r["diagnosticFile"]).read_bytes())
        assert saved["diagnostics"] == r["diagnostics"] and saved["lastAccepted"] == r["lastAccepted"]
        result.setdefault("failures",{})[name] = {k:r[k] for k in ("status","lastAccepted","stages","diagnostics")}
    result["guardControl"] = check_adapter_guard()
    result["status"] = "Accepted"
    write(opts.evidence or work/"acceptance.json",result)


if __name__ == "__main__":
    main()
