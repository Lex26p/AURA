"""R3 bounded acceptance through the Linux production CLI and the native generic pass."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"native/core1-compiler"))
MAIN = ROOT/"examples/generics.cj1"
NESTED = ROOT/"examples/generic-nesting.cj1"
CASES = ROOT/"fixtures/core1/r3/cases.json"
GROWTH = ROOT/"fixtures/core1/r3/growing.cj1"
BOUNDS = {"maxInstances":12, "maxTypeDepth":4, "maxPayloadWords":1}


def read(path):
    return json.loads(path.read_bytes())


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def expect(test, message):
    if not test:
        raise AssertionError(message)


def canonical(model):
    return json.dumps(model, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def changed(source, case):
    model = read(source)
    for action in ("set", "remove", "append"):
        changes = case.get(action, {})
        for path in changes:
            row = model
            parts = path.split("/")
            for part in parts[:-1]:
                row = row[int(part) if isinstance(row, list) else part]
            key = int(parts[-1]) if isinstance(row, list) else parts[-1]
            if action == "set":
                row[key] = changes[path]
            elif action == "remove":
                del row[key]
            else:
                row[key].append(changes[path])
    return model


class Suite:
    def __init__(self, work, compiler):
        self.work = work
        self.compiler = compiler
        self.receipts = {}
        self.records = []

    def record(self, label, check):
        row = {"id":label}
        try:
            check(row)
            row["pass"] = True
        except Exception as exc:
            row.update({"pass":False, "failure":str(exc)})
        self.records.append(row)
        print(label, "PASS" if row["pass"] else row, flush=True)

    def source(self, name, model):
        path = self.work/(name+".cj1")
        path.write_bytes(canonical(model))
        return path

    def build(self, source, label, observed):
        image = self.work/label
        child = subprocess.run(["sh", ROOT/"aura", "build", source, "--output", image,
                                "--compiler", self.compiler], timeout=300, capture_output=True)
        expect(not child.stderr, child.stderr.decode(errors="replace"))
        report = json.loads(child.stdout)
        observed.update({"inputHash":sha(source.read_bytes()), "compilerExit":child.returncode,
                         "status":report["status"], "diagnostics":report.get("diagnostics"),
                         "stage":report.get("stage"), "lastAccepted":report.get("lastAccepted"),
                         "published":report.get("published")})
        return image

    def positive(self, name, source, exit_code, stdout=b"", expected_elf=None, generic=True):
        def check(row):
            image = self.build(source, name, row)
            expect(row["compilerExit"]==0 and row["status"]=="Accepted" and row["published"] is True,
                   "the production compiler rejected this program")
            manifest = read(Path(str(image)+".manifest.json"))
            ir = Path(str(image)+".build")
            raw = image.read_bytes()
            child = subprocess.run([image], capture_output=True, timeout=10)
            row.update({"elfHash":sha(raw), "buildID":manifest["buildID"], "programExit":child.returncode,
                        "stdoutHex":child.stdout.hex(), "stderrHex":child.stderr.hex()})
            expect(raw[:6]==b"\x7fELF\x02\x01" and raw[18:20]==b"\x3e\x00", "expected an x86-64 ELF")
            expect((child.returncode, child.stdout, child.stderr)==(exit_code,stdout,b""), "ELF output mismatch")
            expect(manifest["artifactHash"]==row["elfHash"], "ELF hash differs from manifest")
            if expected_elf:
                expect(row["elfHash"]=="sha256:"+expected_elf, "historical ELF differs")
            if not generic:
                return
            expect(manifest["compiler"]["compilerVersion"]=="R3/1", "unexpected compiler generation")
            stages = manifest["backend"]["stages"]
            expect({"frontend","semantic","oir","mir","backend","assemble","link","elf","publish"}<=stages.keys()
                   and all(value=="Accepted" for value in stages.values()), "incomplete backend receipt")
            row["backendStages"] = stages
            for path, checksum in manifest["intermediates"].items():
                expect(sha((ir/path).read_bytes())==checksum, "IR hash differs for "+path)
            for path in ("instances.json","module.sir","module.oir","module.mir","module.s","elf-validation.json"):
                expect(path in manifest["intermediates"], "missing pinned artifact "+path)
            receipt = read(ir/"instances.json")
            expect(manifest["generics"]["budget"]==BOUNDS, "wrong concrete limits")
            instances = receipt["instances"]
            keyed = {canonical([i["kind"],i["definition"],i["typeArgs"]]):i for i in instances}
            expect(len(instances)==len(keyed)==len({i["id"] for i in instances}), "duplicate instance")
            functions = {f["id"] for f in read(ir/"module.sir")["functions"]}
            for item in instances:
                expect(item["id"] and item["machineKey"] and "dependencies" in item, "incomplete identity")
                if item["kind"]=="function":
                    expect(item["concrete"] in functions, "missing instantiated function in SIR")
            self.receipts[name] = keyed
            row["instanceCount"] = len(instances)
            row["checkedBodies"] = receipt["checkedBodies"]
            if name in ("generics","reordered","changed-body"):
                for definition in ("lib.Maybe", "lib.identity", "lib.copied", "lib.some"):
                    for typ in ("U8","U32"):
                        ids = [v for v in instances if v["definition"]==definition and v["typeArgs"]==[typ]]
                        expect(len(ids)==1, "missing concrete "+definition+"<"+typ+">")
                        if definition=="lib.copied":
                            expect(bool(ids[0]["witnesses"]), "missing concrete Copy witness")
            if name=="nesting":
                expect(any(i["definition"]=="lib.Phantom" and len(i["typeArgs"])==1 for i in instances),
                       "nested type missing")
                expect(any(i["definition"]=="lib.first" and len(i["typeArgs"])==2 for i in instances),
                       "two-parameter function missing")
        self.record(name, check)

    def negative(self, case):
        def check(row):
            base = ROOT/case.get("source","examples/generics.cj1")
            path = self.source(case["id"], changed(base,case))
            image = self.build(path, case["id"], row)
            row["outputsPresent"] = [suffix or "elf" for suffix in ("",".manifest.json",".build",".artifacts")
                                     if os.path.lexists(str(image)+suffix)]
            expect(row["compilerExit"]==1 and row["status"]=="Rejected" and row["published"] is False,
                   "invalid candidate was not rejected")
            expect(not row["outputsPresent"], "rejection created publication resources")
            expect([d["code"] for d in row["diagnostics"]]==[case["diagnostic"]], "diagnostic mismatch")
            expect((row["stage"],row["lastAccepted"])==(case["stage"],case["lastAccepted"]), "stage mismatch")
            if "bound" in case:
                detail = row["diagnostics"][0]["detail"]
                expect(all(key in detail for key in ("definition","typeArgs","chain","limit","budgetKind")),
                       "resource diagnostic is missing context")
                expect(detail["chain"] and detail["definition"] and detail["typeArgs"], "empty resource context")
                expect(detail["budgetKind"]==case["bound"] and detail["limit"]==BOUNDS[case["bound"]],
                       "wrong resource bound")
        self.record(case["id"], check)

    def stable_identity(self, row):
        base, reordered, changed_body = (self.receipts[k] for k in ("generics","reordered","changed-body"))
        expect(base.keys()==reordered.keys()==changed_body.keys(), "instance set depends on declaration order")
        for key, orig in base.items():
            other = reordered[key]
            expect((orig["id"],orig["witnesses"],orig["machineKey"])==
                   (other["id"],other["witnesses"],other["machineKey"]), "order-dependent instance")
            expect(orig["id"]==changed_body[key]["id"], "changed body changed nominal instance identity")
            if orig["definition"] in ("lib.copied","lib.forward"):
                expect(orig["machineKey"]!=changed_body[key]["machineKey"], "stale machine key after body change")
        row["instancesCompared"] = len(base)

    def recursion(self, row):
        # The old physical backend prohibits cyclic call graphs. Check the actual
        # generic/concrete boundary independently, without running an infinite program.
        import generics
        model = read(GROWTH)
        model["modules"][1]["functions"][0]["ops"][0]["typeArgs"] = [{"param":"T"}]
        concrete, receipt = generics.specialize(model, self.compiler, BOUNDS)
        rows = [i for i in receipt["instances"] if i["definition"]=="lib.grow"]
        expect(len(rows)==1, "same-argument recursion generates duplicate instances")
        _, local = rows[0]["concrete"].split(".")
        func = next((f for m in concrete["modules"] for f in m["functions"] if f["id"]==local), None)
        expect(func and func["ops"][0]["function"]==rows[0]["concrete"], "recursive edge not reused")
        row.update({"instanceID":rows[0]["id"],"concrete":rows[0]["concrete"],"stage":"concrete-instances"})

    def witness_and_nominal_identity(self, row):
        from generics import specialize
        model = read(MAIN)
        trait = next(m for m in model["modules"] if m["id"]=="traits")
        next(w for w in trait["witnesses"] if w["type"]=="U8")["version"] = 2
        _, receipt = specialize(model,self.compiler,BOUNDS)
        for typ in ("U8","U32"):
            before = self.receipts["generics"][canonical(["function","lib.copied",[typ]])]
            after = next(i for i in receipt["instances"] if i["definition"]=="lib.copied" and i["typeArgs"]==[typ])
            expect((before["id"]!=after["id"])==(typ=="U8"), "witness version not isolated by type")
            expect((before["witnesses"]!=after["witnesses"])==(typ=="U8"), "witness set mismatch")
        nested = read(NESTED)
        lib = next(m for m in nested["modules"] if m["id"]=="lib")
        alias = copy.deepcopy(next(t for t in lib["types"] if t["id"]=="Phantom"))
        alias["id"] = "OtherPhantom"
        lib["types"].append(alias)
        app = next(m for m in nested["modules"] if m["id"]=="app")
        construct = copy.deepcopy(app["functions"][0]["ops"][0])
        construct["id"],construct["type"]["sum"] = "other","lib.OtherPhantom"
        ops = app["functions"][0]["ops"]
        ops.extend([construct,{"op":"const","id":"num","type":"U32","value":5},
                    {"op":"call","id":"reversed","function":"lib.first","arg":"num",
                     "typeArgs":["U32",ops[0]["type"]]}])
        _, receipt = specialize(nested,self.compiler,BOUNDS)
        rows = [i for i in receipt["instances"] if i["definition"] in ("lib.Phantom","lib.OtherPhantom")]
        expect(len(rows)==2 and rows[0]["typeArgs"]==rows[1]["typeArgs"] and rows[0]["id"]!=rows[1]["id"],
               "distinct equal-layout sum declarations became the same instance")
        ordered = [i for i in receipt["instances"] if i["definition"]=="lib.first"]
        expect(len(ordered)==2 and ordered[0]["typeIDs"]==list(reversed(ordered[1]["typeIDs"]))
               and ordered[0]["id"]!=ordered[1]["id"], "ordered type parameters lost their identity")
        row.update({"changedWitness":"traits.copy8@2","distinctTypes":[i["id"] for i in rows],
                    "orderedFunctions":[i["id"] for i in ordered]})


def package(target, suite):
    inputs = {"compiler/core1c":suite.compiler, "compiler/core1c.manifest.json":Path(str(suite.compiler)+".manifest.json")}
    for label in ("generics","nesting"):
        image = suite.work/label
        inputs[label+"/program"] = image
        inputs[label+"/program.manifest.json"] = Path(str(image)+".manifest.json")
        for part in sorted(Path(str(image)+".build").iterdir()):
            inputs[label+"/ir/"+part.name] = part
    target.parent.mkdir(parents=True, exist_ok=True)
    sums = []
    with ZipFile(target, "w",compression=ZIP_DEFLATED) as out:
        for name,path in sorted(inputs.items()):
            data = path.read_bytes()
            entry = ZipInfo(name,(1980,1,1,0,0,0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if name=="compiler/core1c" or name.endswith("/program") else 0o100644)<<16
            out.writestr(entry,data,compress_type=ZIP_DEFLATED)
            sums.append(sha(data).removeprefix("sha256:")+"  "+name)
        out.writestr(ZipInfo("SHA256SUMS",(1980,1,1,0,0,0)),("\n".join(sums)+"\n").encode())
    with ZipFile(target) as out:
        for name,path in inputs.items():
            expect(out.read(name)==path.read_bytes(), name)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r3/compiler/core1c")
    p.add_argument("--evidence",type=Path)
    p.add_argument("--package",type=Path)
    p.add_argument("--case",action="append",default=[],help="run only the named negative input")
    args = p.parse_args()
    compiler = args.compiler.absolute()
    expect(compiler.is_file(), "Build the R3 compiler first")
    matrix = read(CASES)
    expect(set(args.case)<={r["id"] for r in matrix}, "unknown case")
    work = ROOT/"build/core1/r3/contracts"
    work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        suite = Suite(Path(scratch), compiler)
        if not args.case:
            suite.positive("generics",MAIN,43)
            suite.positive("nesting",NESTED,17)
            reordered = read(MAIN)
            reordered["modules"].reverse()
            for mod in reordered["modules"]:
                for key in ("imports","interfaces","witnesses","types","functions"):
                    mod.get(key,[]).reverse()
            suite.positive("reordered", suite.source("reordered",reordered), 43)
            body = read(MAIN)
            f = next(f for m in body["modules"] for f in m["functions"] if f["id"]=="copied")
            f["ops"].append({"op":"copy","id":"again","value":"saved"})
            f["ret"]="again"
            suite.positive("changed-body",suite.source("changed-body",body),43)
            suite.record("instance-and-machine-identities",suite.stable_identity)
            suite.record("same-arguments-recursion",suite.recursion)
            suite.record("witness-version-and-nominal-declaration",suite.witness_and_nominal_identity)
            suite.positive("r2-lookup", ROOT/"examples/lookup.cj1",41,
                           expected_elf="e8c10f298d6776b8e03093b15694ddd1edc2b1e3b03433b52c2484748522e94e",generic=False)
            suite.positive("core0-bootstrap-meter",ROOT/"archive/core0-rc1/native/stage2/examples/modules.cj1",57,b"9\0",
                           "39daa95b7d4d61c157cc340ba4517eaf2a7c36c284b04316c5f197ba130fa862",generic=False)
        for case in matrix:
            if not args.case or case["id"] in args.case:
                suite.negative(case)
        passed = all(r["pass"] for r in suite.records)
        evidence = {"format":"AURA.Core1.GenericContractRun/1","compilerHash":sha(compiler.read_bytes()),
                    "matrixHash":sha(CASES.read_bytes()),"pass":passed,"cases":suite.records}
        if args.package and passed and not args.case:
            package(args.package,suite)
            evidence["packageHash"] = sha(args.package.read_bytes())
        if args.evidence:
            args.evidence.parent.mkdir(parents=True,exist_ok=True)
            args.evidence.write_text(json.dumps(evidence,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    return 0 if passed else 1


if __name__=="__main__":
    raise SystemExit(main())
