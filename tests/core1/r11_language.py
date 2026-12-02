"""Exercise recursive page-order calculations and public structured CJ1 admission."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT, load, sha


EXAMPLE = ROOT / "examples/physical-memory"
OUT = ROOT / "build/core1/r11/language"


def function(ident, params, result, body, locals_=()):
    return {"id":ident,"params":params,"result":result,"locals":list(locals_),"body":body}


def recursive_input():
    project = load(EXAMPLE / "project.cj1")
    allocator = load(EXAMPLE / "allocator.cj1")
    order, power = (next(f for f in allocator["functions"] if f["id"] == ident)
                    for ident in ("pageOrder", "isPower"))
    # Replace the bodies of the two numerical helpers with recursive equivalents.
    # Keep the original argument and return types; input words arrive after linking.
    size = lambda n: ["as","USize",n]
    zero, one, two = map(size,(0,1,2))
    order["locals"] = []
    order["body"] = [
        ["if",["<=","p",one],[["return",zero]],[]],
        ["return",["+",one,["call","pageOrder",["/","p",two]]]]]
    power["body"] = [
        ["if",["==","p",zero],[["return",False]],[]],
        ["if",["==","p",one],[["return",True]],[]],
        ["return",["call","evenFactor","p"]]]
    factor = function("evenFactor",[["p","USize"]],"Bool",[
        ["if",["!=",["%","p",two],zero],[["return",False]],[]],
        ["return",["call","isPower",["/","p",two]]]])
    main = function("main",[],"U64",[
        ["while",["not",["eof"]],[
            ["set","p",["as","USize",["read"]]],
            ["write",["as","U64",["call","pageOrder","p"]]],
            ["if",["call","isPower","p"],[["write",1]],[["write",0]]]]],
        ["return",0]], [["p","USize"]])
    project["modules"] = [{"id":"console","types":[],"functions":[order,power,factor,main]}]
    return project


def negative(model, name):
    module = model["modules"][0]
    main = module["functions"][-1]
    if name == "alias":
        args = [["left","USize","mut"],["right","USize","mut"]]
        module["functions"].append(function("pair",args,"Unit",[["return"]]))
        main["body"].insert(0,["do",["call","pair","p","p"]])
    elif name == "owner":
        main["locals"].extend([["a","Vec<U64>"],["b","Vec<U64>"]])
        main["body"].insert(0,["set","a","b"])
    elif name == "witness":
        formal = function("orderBy",[["a","T"],["b","T"]],"Bool",[["return",["wcall","less","a","b"]]])
        formal["typeParams"] = ["T"]
        formal["witnessParams"] = [["less",["T","T"],"Bool"]]
        module["functions"].append(formal)
        main["body"].insert(0,["do",["apply","orderBy",["USize"],["pageOrder"],"p","p"]])
    elif name == "arity":
        main["body"].insert(0,["do",["call","pageOrder"]])
    elif name == "type":
        main["body"].insert(0,["do",["call","pageOrder",7]])
    elif name == "layout":
        module["types"].append({"id":"Loop","fields":[["child","Loop"]]})
    else:
        raise ValueError(name)


def build(model, label, image):
    source = OUT / (label + ".cj1")
    source.write_text(json.dumps(model,sort_keys=True,separators=(",",":"))+"\n")
    run = subprocess.run(["sh",ROOT/"aura","build",source,"--output",image],
                         capture_output=True,timeout=90)
    assert not run.stderr,run.stderr
    return run.returncode, json.loads(run.stdout)


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    image = OUT / "page-orders"
    model = recursive_input()
    code, accepted = build(model,"recursive",image)
    assert code == 0 and accepted["published"],accepted
    inputs = [0,1,2,7,9,16,2**40,3*2**48,2**63,2**64-1]
    packet = struct.pack("<" + "Q"*len(inputs), *inputs)
    run = subprocess.run([image],input=packet,capture_output=True,timeout=10)
    expected = [(max(0,n.bit_length()-1),int(n != 0 and n.bit_count() == 1)) for n in inputs]
    assert (run.returncode,run.stderr) == (0,b"") and list(struct.iter_unpack("<QQ",run.stdout)) == expected
    ir = Path(str(image)+".build")
    link = next(item for path in ir.glob("*.json") if isinstance(item := load(path),dict)
                and item.get("format") == "AURA.Core1.StructuredLink/1")
    calls = {name:link["functions"][name]["calls"] for name in ("pageOrder","isPower","evenFactor")}
    assert calls == {"pageOrder":{"pageOrder":1},"isPower":{"evenFactor":1},"evenFactor":{"isPower":1}}
    sidecar = Path(str(image)+".manifest.json")
    original = (sha(image),sha(sidecar))
    reasons = {"alias":"BorrowConflict","owner":"OwnerCopy","witness":"WitnessSignature",
               "arity":"CallArity","type":"StructuredTypeMismatch","layout":"RecursiveValueLayout"}
    for label, reason in reasons.items():
        bad = deepcopy(model)
        negative(bad,label)
        code, result = build(bad,label,image)
        assert code == 1 and not result["published"] and result["diagnostics"][0]["code"] == reason,(label,result)
        assert (sha(image),sha(sidecar)) == original
    report = {"format":"AURA.Core1.StructuredLanguageAcceptance/1","status":"Accepted",
              "buildID":accepted["buildID"],"elf":original[0],"manifest":original[1],"machineCalls":calls,
              "cases":[{"pages":n,"order":k,"powerOfTwo":bool(bit)} for n,(k,bit) in zip(inputs,expected)],
              "rejections":reasons,"publishedELFPreserved":True}
    (ROOT/"evidence/core1/r11-language.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("Accepted: direct and mutual recursion, 10 numeric inputs, 6 refused source mutations")


if __name__ == "__main__":
    main()
