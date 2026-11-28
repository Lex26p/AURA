"""Qualify each compiler generation on the same three pinned Core0 programs."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from stage1_acceptance import build, measured, write
from stage1_process import POINTS, symbol
from native.stage2.identity import compiler_release
from w5.publish import locations
from w5.support import bounded, sha

WORK = ROOT/"build/w8.10/qualification"
EVIDENCE = ROOT/"evidence/bootstrap/w8.10"
EXAMPLES = ROOT/"native/stage2/examples"
EXPECTED = {"arithmetic":(63,b""),"modules":(57,bytes.fromhex("3900")),"memory":(40,b"")}


def load(path):
    return json.loads(bounded(path))


def generation(stage, binary):
    base = WORK/stage
    base.mkdir(parents=True,exist_ok=True)
    facts = {"programs":{}}
    if binary:
        producer = compiler_release(binary)
        assert producer["generation"]==int(stage[-1])
        rc,out,err,stats = measured([binary,"--version"])
        assert rc==0 and out.strip() and not err
        facts.update(producer=producer,version=out.decode().strip(),startup=stats,elfBytes=binary.stat().st_size)
    for name,(exit_code,stdout) in EXPECTED.items():
        source,output = EXAMPLES/(name+".cj1"),base/name
        argv = [binary,"build",source,"--clean"] if binary else ["sh",ROOT/"aura-core0","build",source,"--compiler","bootstrap"]
        m,r,stats = build(argv,source,output)
        if binary:
            assert r["compiler"]==producer==m["components"][stage] and r["reused"]==[]
            assert all(v=="Accepted" for v in r["stages"].values())
            assert r["adapterAudit"]["pythonProducerCalls"]==r["adapterAudit"]["nativeLibraryLoads"]==0
        rc,out,err,_ = measured([output])
        assert (rc,out,err)==(exit_code,stdout,b""),(name,rc,out,err)
        facts["programs"][name] = {"project":m["project"],"revision":m["revision"],"root":m["root"],
            "source":sha(bounded(source)),"status":r["status"],"diagnostics":r.get("diagnostics",[]),
            "buildID":m["buildID"],"validationID":m.get("validationID"),"validation":m["validation"],"elfHash":m["artifactHash"],
            "manifest":sha(bounded(locations(output)[1])),"metrics":stats,"stages":r.get("stages"),
            "adapterAudit":r.get("adapterAudit"),"exitCode":rc,"stdoutHex":out.hex(),"stderrHex":err.hex()}
        print(stage,name,rc,out.hex(),flush=True)
    write(EVIDENCE/(stage+"-programs.json"),facts)


def failures(binary):
    rows = {}
    folder = WORK/"failures"
    folder.mkdir(parents=True,exist_ok=True)
    for name,source,env,stage,last,code in (
        ("semantic",ROOT/"native/stage1/examples/wrong-result.cj1",None,"semantic","frontend","TypeMismatch"),
        ("toolchain",EXAMPLES/"arithmetic.cj1",{**os.environ,"PATH":"/nonexistent-aura-test"},"assemble","backend","ToolIdentity")):
        output = folder/name
        r = build([binary,"build",source,"--clean"],source,output,expected=1,env=env)
        assert r["compiler"]==compiler_release(binary) and r["status"]=="Rejected"
        assert r["lastAccepted"]==last and r["stages"][stage]=="Rejected" and r["diagnostics"][0]["code"]==code,r
        assert not output.exists() and not locations(output)[1].exists()
        saved = load(Path(r["diagnosticFile"]))
        assert all(saved[k]==r[k] for k in ("status","lastAccepted","stages","diagnostics"))
        rows[name] = {k:r[k] for k in ("status","lastAccepted","stages","diagnostics")}
        rows[name].update(exitCode=1,publishedELF=False,savedDiagnostic=sha(bounded(Path(r["diagnosticFile"]))))
    write(EVIDENCE/"errors.json",rows)


def trace(binary):
    folder = WORK/"trace"
    folder.mkdir(parents=True,exist_ok=True)
    labels = {name:symbol(project,name) for name,project in POINTS.items()}
    setup = ["set pagination off","set confirm off","set debuginfod enabled off","set follow-fork-mode parent",
             "set detach-on-fork on"]
    for name,label in labels.items():
        setup += ["tbreak "+label,"commands","silent",f'printf "AURA_NATIVE_HIT {name}\\n"',"continue","end"]
    script = folder/"trace.gdb"
    script.write_text("\n".join(setup+["run",""]))
    report = folder/"driver.json"
    run = subprocess.run(["gdb","-nx","-q","-batch","-iex","set auto-load off","-x",script,"--args",binary,
                          "build",EXAMPLES/"modules.cj1","--clean","--output",folder/"modules","--diagnostics",report],
                         capture_output=True,timeout=240)
    stdout = run.stdout.decode(errors="replace")
    (folder/"gdb.log").write_bytes(run.stdout+run.stderr)
    hits = re.findall(r"^AURA_NATIVE_HIT (\w+)$",stdout,re.M)
    assert run.returncode==0 and hits==list(labels),(hits,stdout[-1600:])
    r = load(report)
    assert r["status"]=="Accepted" and r["reused"]==[] and r["compiler"]==compiler_release(binary)
    a = r["adapterAudit"]
    assert a["pythonProducerCalls"]==a["nativeLibraryLoads"]==0 and all(a["tools"][k]>0 for k in ("as","ld"))
    needed = subprocess.check_output(["readelf","-d",binary],text=True)
    write(EVIDENCE/"native-route.json",{"producer":r["compiler"],"nativeBreakpoints":hits,
          "symbols":labels,"adapterAudit":a,"needed":re.findall(r"\(NEEDED\).*?\[(.+?)\]",needed),
          "project":r["project"],"revision":r["revision"],"elf":r["artifactHash"]})


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("stage0","stage1","stage2","errors","trace","compare"))
    parser.add_argument("--compiler",type=Path)
    args = parser.parse_args()
    if args.mode not in ("stage0","compare") and not args.compiler:
        parser.error("--compiler is required for this mode")
    binary = args.compiler.resolve() if args.compiler else None
    if args.mode=="errors":
        failures(binary)
    elif args.mode=="trace":
        trace(binary)
    elif args.mode=="compare":
        from stage2_compare import compare
        compare()
    else:
        generation(args.mode,binary)
