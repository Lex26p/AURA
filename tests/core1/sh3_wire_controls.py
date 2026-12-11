"""SH3 direct tests on the admitted ELF and on its bounded reply decoder."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
from frontend import Diagnostic
from publication import digest, canonical
import sh3_wire as wire


def declaration(kind, key, phase="ok"):
    return {"kind":kind,"key":key,"phase":phase}


def source_slots(module):
    return [declaration(kind,item["id"]) for kind,field in (("type","types"),("function","functions"))
            for item in module[field]]


def direct(fd, request, *, status=0, memory_limit=None):
    def limit_data():
        resource.setrlimit(resource.RLIMIT_DATA,(memory_limit,memory_limit))
    child = subprocess.run([f"/proc/self/fd/{fd}"],pass_fds=(fd,),capture_output=True,input=request,
                           env={},cwd="/",timeout=12,preexec_fn=limit_data if memory_limit else None)
    assert child.returncode == status and not child.stderr, (status,child.returncode,child.stderr)
    return child.stdout


def reject(action, expected, detail):
    try:
        action()
    except Diagnostic as exc:
        assert (exc.code,exc.stage,exc.detail) == (expected,"sh3-wire",detail), (exc.code,exc.stage,exc.detail)
        return {"expected":expected,"actual":exc.code,"stage":exc.stage,"detail":exc.detail}
    raise AssertionError("unexpected acceptance of " + expected)


def qualifications(fd):
    initial_fds = len(os.listdir("/proc/self/fd"))
    directory = ROOT/"examples/physical-memory"
    buddy, memory = (json.loads((directory/p).read_bytes()) for p in ("allocator.cj1","map.cj1"))
    scalar = ["Bool","U32","U64","USize","Unit"]
    empty = {"types":[],"functions":[]}
    buddy_context = {"types":scalar,"functions":[]}
    memory_context = {"types":scalar+[t["id"] for t in buddy["types"]],"functions":[f["id"] for f in buddy["functions"]]}
    cases = {}
    def check_case(label, module, context, slots, expected, status="Accepted"):
        request = wire.encode_request(module,context,slots)
        frame = direct(fd,request)
        result = wire.exchange(fd,module,context,slots)
        assert result["interface"] == wire.INTERFACE and result["status"] == status
        fault = None if status=="Accepted" else len(expected)
        assert result["at"] == fault
        # Expectations are given in source order. The direct wire and process adapter run separately.
        rows = [{"kind":kind,"key":key,"qualified":module+"."+key,"ordinal":i,"ref":i}
                for i,(kind,key) in enumerate(expected)]
        assert result["declarations"] == rows
        assert frame == wire.encode_response(module,result)
        assert digest(frame) == result["outputHash"] and digest(request) == result["inputHash"]
        cases[label] = {"expectedStatus":status, "actualStatus":result["status"],"accepted":len(rows),"faultRef":fault,
                        "module":module,"requestBytes":len(request),"inputSHA":digest(request),"outputSHA":digest(frame)}
        return result
    gold = json.loads((ROOT/"evidence/self-hosting/sh3-golden.json").read_bytes())["cases"]["original"]["rows"]
    original = check_case("memoryMap",memory["id"],memory_context,source_slots(memory),[(r["kind"],r["key"]) for r in gold])
    assert original["declarations"] == gold
    buddy_expected = [("type",t["id"]) for t in buddy["types"]]+[("function",f["id"]) for f in buddy["functions"]]
    check_case("differentRealModule",buddy["id"],buddy_context,source_slots(buddy),buddy_expected)
    check_case("empty","Void",empty,[],[])
    prefix = "A"+"z"*46
    pairs = [("type","Foo"),("type","foo"),("type","Food"),("type",prefix+"X"),("type",prefix+"Y"),("function","Foo")]
    for label, sequence in (("exactNames",pairs),("newSourceOrder",[pairs[3],pairs[0],pairs[4],pairs[1],pairs[2],pairs[5]])):
        check_case(label,"Alternate",empty,[declaration(*p) for p in sequence],sequence)
    large = [("function","record"+str(i)) for i in range(300)]
    check_case("over16KiB","Batch",empty,[declaration(*p) for p in large],large)
    assert cases["over16KiB"]["requestBytes"] > 16384
    check_case("duplicateBeforeContent","X",{"types":[],"functions":["existing"]},
               [declaration("type","New"),declaration("function","existing","content")],[("type","New")],"DuplicateDefinition")
    check_case("shapeBeforeDuplicate","X",{"types":["used"],"functions":[]},[declaration("type","used","shape")],[],"Shape")
    check_case("contentBeforeLaterDuplicate","X",empty,[declaration("function","p","content"),
               declaration("function","p")],[],"Content")

    slots = [declaration("type","First"),declaration("type","Middle"),declaration("function","Last")]
    request = wire.encode_request("X",empty,slots)
    frame = direct(fd,request)
    def decode(value):
        return wire.decode_response(value,"X",slots)
    def put(data,offset,value):
        return data[:offset]+struct.pack("<Q",value)+data[offset+8:]
    first, second = 72,160
    swapped = frame[:first]+frame[second:second+88]+frame[first:second]+frame[second+88:]
    renumbered = put(put(swapped,first+16,0),second+16,1)
    forged = put(put(renumbered,first+24,0),second+24,1)
    faults = {}
    for label,value,code,detail in (
            ("reordered",swapped,"SH3WireOrder","insertion ordinal"),
            ("renumberedOrder",renumbered,"SH3WireReference","source ordinal"),
            ("renumberedReferences",forged,"SH3WireReference","declaration key"),
            ("omittedLast",frame[:-112]+frame[-24:],"SH3WireReference","incomplete accepted index"),
            ("repeated",frame[:second]+frame[first:second]+frame[second+88:],"SH3WireOrder","insertion ordinal"),
            ("wrongKind",put(frame,first+8,1),"SH3WireReference","declaration kind or phase"),
            ("foreignRef",put(frame,first+24,200),"SH3WireReference","source ordinal"),
            ("wrongOwner",put(frame,24,89),"SH3WireReference","module identity"),
            ("badPadding",put(frame,first+80,42),"SH3WireFrame","name length or padding"),
            ("truncated",frame[:-8],"SH3WireFrame","reply length"),
            ("missing",b"","SH3WireFrame","reply length"),
            ("oversized",frame+b"x"*8,"SH3WireFrame","reply length")):
        faults[label] = {**reject(lambda:decode(value),code,detail),"suppliedSHA":digest(value)}
    for label,value,exit_status in (
            ("partialRequest",request[:-1],64),("unknownVersion",put(request,8,2),65),
            ("extraWord",request+b"x"*8,65),("invalidCount",put(request,24,2**64-1),66),
            ("entryBudget",put(request,16,2),66)):
        partial = direct(fd,value,status=exit_status)
        faults[label] = {"expectedExit":exit_status,"actualExit":exit_status,"suppliedSHA":digest(value),
                         "stdoutBytes":len(partial)}
    faults["overflow"] = reject(lambda:wire.size_bytes(12,(wire.U64_MAX,11)),"SH3WireOverflow","record count")
    faults["bytesOverflow"] = reject(lambda:wire.size_bytes(12,(wire.U64_MAX//8,1)),"SH3WireOverflow","byte count")
    faults["hostBudget"] = reject(lambda:wire.encode_request("X",empty,slots,capacity=2),"SH3WireBudget","entry capacity")
    # bool and float compare equal to some ints in Python but cannot identify a declaration in JSON.
    accepted = decode(frame)
    for field in ("ordinal","ref"):
        for label,invalid in (("Boolean",False),("Float",0.0)):
            rows = [{**accepted["declarations"][0],field:invalid},*accepted["declarations"][1:]]
            faults[field+label] = reject(lambda:wire.encode_response("X",{**accepted,"declarations":rows}),
                                         "SH3WireReference","source ordinal")
    for label,invalid in (("Boolean",False),("Float",0.0)):
        fault = {"status":"DuplicateDefinition","at":invalid,"declarations":[]}
        faults["at"+label] = reject(lambda:wire.encode_response("X",fault),"SH3WireReference","failure prefix")
    # Kernel ENOMEM on the actual mmap used by reserve. The frame is valid and in budget.
    memory_request = wire.encode_request("X",{"types":["X"]*4096,"functions":[]},[])
    partial = direct(fd,memory_request,status=67,memory_limit=65536)
    assert partial == b""
    faults["kernelMemoryExhaustion"] = {"expectedExit":67,"actualExit":67,"limitBytes":65536,
                                        "inputSHA":digest(memory_request),"stdoutBytes":0}
    launch = subprocess.Popen
    def limited(*args,**kwargs):
        return launch(*args,**kwargs,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_DATA,(65536,65536)))
    with patch.object(wire.subprocess,"Popen",limited):
        faults["hostMemoryDiagnostic"] = reject(lambda:wire.exchange(fd,"X",{"types":["X"]*4096,"functions":[]},[]),
                                                "SH3IndexMemory",67)
    children = []
    def stopped(*args,**kwargs):
        p = launch(*args,**kwargs)
        children.append(p)
        os.kill(p.pid,signal.SIGSTOP)
        return p
    with patch.object(wire.subprocess,"Popen",stopped):
        faults["timeout"] = reject(lambda:wire.exchange(fd,"X",empty,slots,timeout=0.1),"SH3WireTimeout","index transaction")
    assert len(children)==1 and children[0].returncode is not None
    with patch.object(wire,"CHUNK",3):
        recovered = wire.exchange(fd,"X",empty,slots)
    assert recovered["outputHash"] == digest(frame)
    assert len(os.listdir("/proc/self/fd")) == initial_fds
    return {"status":"Accepted","interface":wire.INTERFACE,"T2":cases,"T5":faults,
            "recoveredOutput":recovered["outputHash"],"descriptorBalance":0}


def verifier_controls(component, work):
    """Audit the independent replay at the receipt layer, beyond the outer release hash."""
    import cli  # configure the regular tools import path
    import structured_build
    from sh3_control import DEFINITIONS, ModuleIndex, verify_receipt

    source = ROOT/"examples/physical-memory/project.cj1"
    project, _, size = cli.read_project_with_size(source)
    control = ModuleIndex(component)
    model, _ = structured_build.resolve(project,source.parent,size,control=control)
    image = work/"r9"
    with ZipFile(ROOT/"evidence/core1/r9-products.zip") as archive:
        image.write_bytes(archive.read("compiler/core1c"))
    assert digest(image.read_bytes()) == json.loads((ROOT/"evidence/core1/r9-compiler.manifest.json").read_bytes())["artifactHash"]
    image.chmod(0o500)
    plan = control.analyze(model,image)
    original = control.receipt
    artifacts = {"input-project.cj1":source,"input-module-1.cj1":source.with_name("map.cj1"),
                 DEFINITIONS:work/DEFINITIONS}
    manifest = {"sh3Index":original["authority"]["admissionID"]}
    def replay(receipt):
        artifacts[DEFINITIONS].write_bytes(canonical(receipt["result"]))
        return verify_receipt(receipt,artifacts,manifest,model,image,replay=True)
    def rejected(receipt, item):
        try:
            replay(receipt)
        except Diagnostic as exc:
            assert (exc.code,exc.stage,exc.context["definition"]) == ("SH3IndexIdentity","consistency",item)
            return {"expected":"SH3IndexIdentity","actual":exc.code,"stage":exc.stage,"item":item,
                    "receiptSHA":digest(canonical(receipt))}
        raise AssertionError("independent receipt replay accepted changed " + item)

    assert replay(original) == plan
    findings = {}
    for label,invalid in (("Boolean",False),("Float",0.0)):
        changed = deepcopy(original)
        changed["result"]["declarations"][0]["ref"] = invalid
        # Candidate updates both its result digest and its independent definitions file.
        changed["resultHash"] = digest(canonical(changed["result"]))
        findings["resealedResult"+label] = rejected(changed,"published definitions")
    changed = deepcopy(original)
    names = changed["context"]["types"]
    names[0], names[1] = names[1], names[0]
    module = model["modules"][original["moduleIndex"]]
    claimed_input = wire.encode_request(module["id"],changed["context"],source_slots(module))
    changed["inputHash"] = changed["reply"]["inputHash"] = digest(claimed_input)
    findings["resealedIncomingContext"] = rejected(changed,"incoming namespace")
    assert replay(original) == plan
    return {"originalReceipt":digest(canonical(original)),"ordinaryPlanMatched":True,"mutations":findings}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    from sh3_admission import admitted_component
    with admitted_component(args.component) as (descriptor,authority):
        report = {**qualifications(descriptor),"admissionID":authority["admissionID"],"elfHash":authority["elfHash"]}
    with TemporaryDirectory(prefix="sh3-wire-audit-") as directory:
        report["independentReceiptChecks"] = verifier_controls(args.component,Path(directory))
    args.output.parent.mkdir(exist_ok=True,parents=True)
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("SH3 T2 and T5 passed")
