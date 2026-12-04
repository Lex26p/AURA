"""Exercise O3 fallback on CJ1 sources and R16 on real, independently relinked Q1 products."""
import argparse
import copy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"native/core1-compiler"))
import cli
import bootstrap
from allocation_link import LD_FLAGS
from consistency_machine import tool
from consistency_native import FILES, observe, verify
from consistency_semantic import sir
from frontend import Diagnostic
from publication import canonical, digest, file_hash
from structured_backend import encode
from structured_build import analyze


def load(path):
    return json.loads(path.read_bytes())


def refusal(action, expected):
    try:
        action()
    except Diagnostic as error:
        assert error.code == expected, (error.code, error.detail, expected)
        return error.code
    raise AssertionError("missing diagnostic " + expected)


def function(name, params, result, body):
    return {"id":name,"params":params,"locals":[],"result":result,"body":body}


def language_cases(compiler, work, runtime):
    model = load(ROOT/"examples/flow/group-u64.cj1")
    model["project"]["entry"] = "probe.main"
    types = [{"id":"Word","fields":[["n","U64"]]}, {"id":"Pair","fields":[["a","U64"],["b","U64"]]},
             {"id":"Narrow","fields":[["n","U32"]]},
             {"id":"Packed","layout":"packed","fields":[["n","U64"]]},
             {"id":"Owner","fields":[["n","Vec<U64>"]]}]
    # Run one observable write followed by checked division by zero.
    main = function("main", [], "U64", [["write",17],["return",["call","quotient",["record","Word",12]]]])
    simple = [["return","x.n"]]
    funcs = [
        function("owner", [["x","Owner"]], "Vec<U64>", [["return",["move","x.n"]]]),
        function("aggregate", [["x","Pair"]], "Pair", [["return","x"]]),
        function("narrow", [["x","Narrow"]], "U32", simple),
        function("packed", [["x","Packed"]], "U64", simple),
        function("mutArg", [["x","Word","mut"]], "U64", simple),
        function("quotient", [["x","Word"]], "U64", [["return",["/","x.n",0]]]),
        function("effect", [["x","Word"]], "U64", [["write","x.n"],["return","x.n"]]),
        main]
    model["modules"] = [{"id":"probe","types":types,"functions":funcs}]
    rejected = {}
    invalid = [
        ("nonCopy", function("bad", [["x","Owner"]], "Vec<U64>", simple), "OwnerCopy"),
        ("typeMismatch", function("bad", [["x","Word"]], "Bool", simple), "StructuredTypeMismatch"),
        ("activeBorrow", function("bad", [["xs","Vec<U64>"]], "U64", [
            ["with.elem","xs",["as","USize",0],"v",[["drop","xs"]]],["return",0]]), "BorrowConflict")]
    for name, bad, diagnostic in invalid:
        invalid_model = copy.deepcopy(model)
        invalid_model["modules"][0]["functions"].append(bad)
        rejected[name] = refusal(lambda: analyze(invalid_model, compiler), diagnostic)

    plan = analyze(model, compiler)
    trace = {}
    asm = encode(plan, trace)
    lines = asm.decode("ascii").splitlines()
    admitted = {}
    checks = {"owner":"rep stosb","aggregate":"rep movsb","narrow":"movl %eax,(%rdi)","packed":"leaq ",
              "mutArg":"leaq ","quotient":"jz ","effect":"call aura_r11_write"}
    for name, instruction in checks.items():
        record = trace[name]
        assert "directDestination" not in record and record["frameBytes"] >= 32, name
        owned = [lines[n-1] for a,b,op in record["lines"] if op is not None for n in range(a,b)]
        assert any(line.startswith(instruction) for line in owned), (name,owned)
        admitted[name] = {"path":"ordinary","frame":record["frameBytes"],"instruction":instruction.strip()}
    image = work/"fallback"
    (work/"structured.s").write_bytes(asm)
    tool(["as","--64",work/"structured.s","-o",work/"structured.o"])
    tool(["ld",*LD_FLAGS,"-T",ROOT/"native/core1-compiler/allocation.ld",work/"structured.o",runtime,"-o",image])
    run = subprocess.run([image],capture_output=True,timeout=5)
    assert (run.returncode,run.stdout,run.stderr) == (70,(17).to_bytes(8,"little"),b""), run
    return {"refusals":rejected,"ordinary":admitted,"checkedDivision":{"exit":70,"stdoutU64":[17]}}


def machine_cases(base, image, work):
    original = Path(str(base)+".build")
    bundle = Path(str(image)+".build")
    plan, typed = (load(bundle/name) for name in ("semantic-plan.json","sir.json"))
    assert plan == load(original/"semantic-plan.json") and typed == load(original/"sir.json")
    verify(original, plan, typed, base)
    verify(bundle, plan, typed, image)
    mapping = load(bundle/FILES[0])
    assert [name for name,trace in mapping["functions"].items() if "directDestination" in trace] == ["encode"]
    machine = load(bundle/FILES[2])["functions"]["encode"]
    witness = machine["directDestination"]
    assert any((lo,hi,owner) == (witness["start"],witness["end"]+2,witness["source"])
               for lo,hi,owner in machine["spans"]), witness  # four loads/stores, then a local short jump
    for name in (*FILES,"structured.s","structured.o"):
        shutil.copyfile(bundle/name, work/name)
    results = {}
    for key,wrong in [("source","other:body/0"),("operandPath",[0,True]),("destination","abi.argument"),
                      ("place","v.other"),("elided","dead-code"),("rule","copy-any")]:
        changed = copy.deepcopy(mapping)
        changed["functions"]["encode"]["directDestination"][key] = wrong
        results["provenance-"+key] = refusal(lambda: observe(work,plan,typed,image,changed), "StageControlMismatch")
    changed = copy.deepcopy(mapping)
    del changed["functions"]["encode"]["directDestination"]
    results["missingProvenance"] = refusal(lambda: observe(work,plan,typed,image,changed), "StageControlMismatch")
    changed = copy.deepcopy(mapping)
    spans = changed["functions"]["encode"]["lines"]
    index, = (i for i,row in enumerate(spans) if row[2] == witness["source"])
    assert spans[index-1][1] == spans[index][0]
    spans[index-1][1] += 1
    spans[index][0] += 1
    results["instructionOwner"] = refusal(lambda: observe(work,plan,typed,image,changed), "StageControlMismatch")

    forged = load(work/FILES[2])
    forged["functions"]["encode"]["directDestination"]["end"] += 1
    (work/FILES[2]).write_bytes(canonical(forged))
    results["machineExtent"] = refusal(lambda: verify(work,plan,typed,image), "StageObjectMismatch")
    shutil.copyfile(bundle/FILES[2], work/FILES[2])
    shutil.copyfile(original/"structured.o", work/"structured.o")
    results["substitutedObject"] = refusal(lambda: verify(work,plan,typed,image), "StageObjectMismatch")
    shutil.copyfile(bundle/"structured.o", work/"structured.o")

    # Refresh both parent hashes to exercise the semantic proof independently
    # of the surrounding provenance hashes and plan/SIR equality check.
    for key, typ, attribute, value in (("width","U64","bits",32), ("alignment","Value","align",1),
                                      ("nominalIdentity","U64","identity","values.Word")):
        altered = copy.deepcopy(plan)
        altered["types"][typ][attribute] = value
        if key == "alignment":
            altered["types"][typ]["representation"] = "packed"
        view = sir(altered)
        changed = copy.deepcopy(mapping)
        changed["parent"] = digest(canonical(view))
        results[key] = refusal(lambda: observe(work,altered,view,image,changed), "StageOperandMismatch")
        if key == "alignment":
            del changed["functions"]["encode"]["directDestination"]
            results["alignmentWithoutClaim"] = refusal(lambda: observe(work,altered,view,image,changed),
                                                      "StageControlMismatch")

    # R16 sees matching source, ET_REL, relocations, and freshly linked RX
    # bytes. It must diagnose the data path itself.
    source = (bundle/"structured.s").read_text("ascii").splitlines()
    owned = [n-1 for a,b,op in mapping["functions"]["encode"]["lines"] if op == witness["source"] for n in range(a,b)]
    changes = (("wrongDestination","movq -8(%rbp),%rdi","movq -16(%rbp),%rdi"),
               ("wrongSource","movq -16(%rbp),%rsi","movq -8(%rbp),%rsi"),
               ("shortStore","movq %rax,(%rdi)","movl %eax,(%rdi)"))
    for name, before, after in changes:
        position, = (i for i in owned if source[i] == before)
        lines = list(source)
        lines[position] = after
        (work/"structured.s").write_bytes(("\n".join(lines)+"\n").encode("ascii"))
        changed = copy.deepcopy(mapping)
        changed["assembly"] = file_hash(work/"structured.s")
        tool(["as","--64",work/"structured.s","-o",work/"structured.o"])
        exe = work/"relinked"
        tool(["ld",*LD_FLAGS,"-T",ROOT/"native/core1-compiler/allocation.ld", work/"structured.o",
              bundle/"structured-runtime.o","-o",exe])
        results[name] = refusal(lambda: observe(work,plan,typed,exe,changed), "StageOperandMismatch")
    return {"base":file_hash(base),"candidate":file_hash(image),"nativeSpan":witness,"refusals":results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    output = ROOT/"build/core1/o3"
    parser.add_argument("--base",type=Path,default=output/"base/q1/program")
    parser.add_argument("--candidate",type=Path,default=output/"candidate/q1/program")
    parser.add_argument("--compiler",type=Path,default=cli.DEFAULT)
    parser.add_argument("--report",type=Path,default=ROOT/"evidence/optimization/o3-proofs.json")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-o3-proof-") as directory:
        work = Path(directory)
        machine = machine_cases(args.base,args.candidate,work)
        language = language_cases(args.compiler,work,Path(str(args.candidate)+".build")/"structured-runtime.o")
    report = {"format":"AURA.O3.Proofs/1","status":"Accepted","machine":machine,"language":language}
    args.report.write_bytes(canonical(report)+b"\n")
    print("Accepted O3 source, fallback, provenance, ET_REL and linked instruction checks")


if __name__ == "__main__":
    main()
