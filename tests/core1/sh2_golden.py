"""Reproduce the SH2 reader and declaration observations with the unmodified SH1 frontend."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
BASE = "27df20171f5182889212acd7a54c715327351d3a"
ORACLE = ROOT / "evidence/self-hosting/sh2-golden.json"
SOURCES = ("native/core1-compiler", "tools/core1_profile.py", "manifests/core1-profile.json",
           "catalog", "examples/physical-memory", "examples/generic-nesting.cj1",
           "evidence/core1/r9-products.zip", "evidence/core1/r9-compiler.manifest.json")


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def independent_rows(analysis, selected):
    """Read the actual SH1 tables, retaining their keys and origin even on a partial registration."""
    rows = []
    for key, origin in getattr(analysis, "type_origins", {}).items():
        if any(analysis.decls[key] is item for item in selected.get("types", [])):
            rows.append({"kind":"type", "key":key, "qualified":origin, "ordinal":len(rows)})
    for key, (owner, definition) in getattr(analysis, "funcs", {}).items():
        if any(definition is item for item in selected.get("functions", [])):
            rows.append({"kind":"function", "key":key, "qualified":owner+"."+key, "ordinal":len(rows)})
    return rows


def module_cases(raw):
    d = json.loads(raw)
    def added(table, decl):
        return encode({**d, table:d[table]+[decl]})
    extra = {"id":"MapWindow", "params":[], "locals":[], "result":"U64", "body":[["return",1]]}
    both = json.loads(added("functions", d["functions"][0]))
    both["types"].append(d["types"][0])
    assert raw.endswith(b"\n")
    return {
        "real":raw, "space":raw[:-1]+b" ", "over16KiB":raw.ljust(20*1024, b" "),
        "escapedId":raw.replace(b'"id"', br'"\u0069d"', 1),
        "keyA":raw.replace(b'{', b'{"a":0,', 1),
        "escapedKeyA":raw.replace(b'{', br'{"\u0061":0,', 1),
        "bothKeys":raw.replace(b'{', br'{"a":0,"\u0061":1,', 1),
        "utf8Scalar":raw.replace(b'"mapCode"', '"\U0001f600"'.encode(), 1),
        "surrogatePair":raw.replace(b'"mapCode"', br'"\uD83D\uDE00"', 1),
        "singleSurrogate":raw.replace(b'"mapCode"', br'"\uD800"', 1),
        "badUTF8":b"\xff", "truncatedJSON":raw.rstrip()[:-1],
        "duplicateType":added("types", d["types"][0]), "duplicateFunction":added("functions", d["functions"][0]),
        "twoDefects":encode(both), "separateTables":added("functions", extra),
        "u64Max":added("functions", {**extra,"body":[["return",2**64-1]]}),
        "u64Next":added("functions", {**extra,"body":[["return",2**64]]}),
        "moduleAtLimit":raw.ljust(1024*1024, b" "),
        "moduleOverLimit":raw.ljust(1024*1024+1, b" ")}


def run(tree, current, work):
    sys.path[:0] = [str(tree/"native/core1-compiler"), str(tree/"tools")]
    import cli
    import core1_profile
    import structured_build
    from flow_wire import FlowPolicy
    from frontend import Diagnostic
    from structured_semantic import Analysis
    image = work/"R9"
    with ZipFile(tree/"evidence/core1/r9-products.zip") as bundle:
        image.write_bytes(bundle.read("compiler/core1c"))
    assert sha(image.read_bytes()) == json.loads((tree/"evidence/core1/r9-compiler.manifest.json").read_bytes())["artifactHash"]
    image.chmod(0o755)
    policy = FlowPolicy(image)
    if current:
        from sh2_observations import observe_analysis
    base = tree/"examples/physical-memory"
    dst = work/"project"
    shutil.copytree(base, dst)
    p = dst/"project.cj1"
    project, _, size = core1_profile.read_project_with_size(p)

    def outcome(exc):
        return {"status":"Rejected","lastAccepted":exc.last_accepted,"diagnostics":[cli.diagnostic_record(exc)]}

    def observe(raw):
        (dst/"map.cj1").write_bytes(raw)
        row = {"rawSHA256":sha(raw),"bytes":len(raw),"canonicalSHA256":None,"declarations":[]}
        try:
            resolved, origins = structured_build.resolve(project, dst, size)
            module = resolved["modules"][1]
            assert origins["map.cj1"] == sha(raw)
            try:
                row["canonicalSHA256"] = sha(encode(module))
            except UnicodeEncodeError:
                pass  # Some local-module inputs have no UTF-8 canonical representation.
            if current:
                records=[]
                try:
                    observe_analysis(resolved, policy, module, records.append)
                finally:
                    assert len(records)==1, records
                    row.update(records[0])
            else:
                a = Analysis.__new__(Analysis)
                try:
                    Analysis.__init__(a,resolved,policy)
                    a.run()
                except (Diagnostic,core1_profile.ProfileError) as exc:
                    row.update(outcome(exc))
                else:
                    row.update(status="Accepted",diagnostics=[])
                row.update(module=module["id"], declarations=independent_rows(a,module))
        except (Diagnostic,core1_profile.ProfileError) as exc:
            row.update(outcome(exc))
        return row

    raw=(base/"map.cj1").read_bytes()
    cases = {name:observe(value) for name,value in module_cases(raw).items()}
    # Exact combined non-extended budget includes the canonical envelope and other module bytes.
    padding = 1024*1024 - len(encode(project)) - sum((dst/n).stat().st_size for n in ("allocator.cj1","main.cj1"))
    cases["projectAtLimit"] = observe(raw.ljust(padding, b" "))
    cases["projectOverLimit"] = observe(raw.ljust(padding+1, b" "))

    def envelope(raw):
        path=work/"envelope.cj1"
        path.write_bytes(raw)
        result={"rawSHA256":sha(raw),"bytes":len(raw)}
        try:
            value, profile, nbytes=core1_profile.read_project_with_size(path)
            assert nbytes==len(raw) and profile=="Core1"
            result.update(status="Accepted",diagnostics=[],canonicalSHA256=sha(encode(value)))
        except core1_profile.ProfileError as exc:
            result.update(canonicalSHA256=None, **outcome(exc))
        return result

    narrow=json.loads((tree/"examples/generic-nesting.cj1").read_bytes())
    readers={}
    for tag, header, limit in (("u32",narrow,2**32-1),("u64",project,2**64-1)):
        for label, number in (("Max",limit),("Next",limit+1)):
            readers[tag+label]=envelope(encode({**header,"modules":[{"probe":number}]}))
    for label, payload in (("keyA",b'{"a":0}'),("escapedKeyA",br'{"\u0061":0}'),
                           ("bothKeys",br'{"a":0,"\u0061":0}'),("surrogatePair",br'"\ud83d\ude00"'),
                           ("singleSurrogate",br'"\ud800"'), ("utf8Scalar",'"\U0001f600"'.encode())):
        readers[label]=envelope(encode({**project,"modules":["MARK"]}).replace(b'"MARK"',payload))
    ext = json.loads(encode(project))
    ext["project"]["requires"].append({"id":"data-model","version":1})
    ext["project"]["catalogs"]["data-model"] = 1
    extended_header = work/"extended-project.cj1"
    extended_header.write_bytes(encode(ext))
    ext, _, ext_size = core1_profile.read_project_with_size(extended_header)
    extended = tree/"examples/physical-memory"
    total = ext_size + sum((extended/n).stat().st_size for n in ("map.cj1","allocator.cj1","main.cj1"))
    for suffix,budget in (("At",total), ("Over",total-1)):
        with patch.dict(os.environ, {"AURA_MAX_PROJECT_BYTES":str(budget)}):
            try:
                structured_build.resolve(ext,extended,ext_size)
            except Diagnostic as exc:
                row=outcome(exc)
            else:
                row={"status":"Accepted","diagnostics":[]}
            readers["extendedProject"+suffix]={"budget":budget,"bytes":total,
                                               "envelopeSHA256":sha(extended_header.read_bytes()),**row}
    return {"format":"AURA.SH2.PriorFrontend/1","revision":BASE,"r9":sha(image.read_bytes()),
            "project":sha(p.read_bytes()),"module":"map.cj1","cases":cases,"envelopeReader":readers}


def manual(data):
    cases=data["cases"]
    base=cases["real"]
    assert base["status"]=="Accepted"
    expected_types=["MapWindow","MapEntry","MapRun","MapStatus"]
    expected_funcs=["mapCode","mapWindowStatus","mapEarlier","mapSort","mapAppend","mapNormalize","mapPopulate"]
    expected=[{"ordinal":i,"kind":"type" if i<4 else "function","key":n,"qualified":"memoryMap."+n}
              for i,n in enumerate(expected_types+expected_funcs)]
    assert base["module"]=="memoryMap" and base["declarations"]==expected
    for name in ("space","over16KiB","escapedId"):
        assert cases[name]["status"]=="Accepted" and cases[name]["canonicalSHA256"]==base["canonicalSHA256"]
        assert cases[name]["rawSHA256"]!=base["rawSHA256"]
    for name,accepted,detail in (("duplicateType",4,"MapWindow"),("duplicateFunction",11,"mapCode"),
                                  ("twoDefects",4,"MapWindow")):
        row=cases[name]
        assert row["declarations"]==expected[:accepted]
        assert row["diagnostics"]==[{"code":"DuplicateDefinition","reason":"DuplicateDefinition",
                                     "stage":"semantic","detail":detail}] and row["lastAccepted"]=="frontend"
    separate=cases["separateTables"]
    assert separate["status"]=="Accepted" and separate["declarations"][-1]=={
        "ordinal":11,"kind":"function","key":"MapWindow","qualified":"memoryMap.MapWindow"}
    for pair in (("keyA","escapedKeyA"),("utf8Scalar","surrogatePair")):
        a,b=(cases[n] for n in pair)
        assert a["rawSHA256"]!=b["rawSHA256"] and a["canonicalSHA256"]==b["canonicalSHA256"]!=None
        assert a["diagnostics"]==b["diagnostics"]
    assert cases["bothKeys"]["diagnostics"][0]["code"]=="InvalidCJ1"
    assert cases["singleSurrogate"]["canonicalSHA256"] is None
    for name in ("badUTF8","truncatedJSON","u64Next"):
        assert cases[name]["diagnostics"][0]["code"]=="InvalidCJ1"
    assert cases["projectAtLimit"]["status"]=="Accepted"
    assert cases["projectOverLimit"]["diagnostics"][0]["detail"]=="module set exceeds project budget"
    assert cases["moduleAtLimit"]["diagnostics"][0]["detail"]=="module set exceeds project budget"
    assert cases["moduleOverLimit"]["diagnostics"][0]["detail"]=="module exceeds Core1 document budget"
    readers=data["envelopeReader"]
    for width in ("u32","u64"):
        assert readers[width+"Max"]["status"]=="Accepted" and readers[width+"Next"]["diagnostics"][0]["code"]=="IntegerRange"
    assert readers["bothKeys"]["diagnostics"][0]["code"]=="DuplicateKey"
    assert readers["singleSurrogate"]["diagnostics"][0]["code"]=="InvalidCJ1"
    assert readers["extendedProjectAt"]["status"]=="Accepted"
    assert readers["extendedProjectOver"]["diagnostics"][0]["code"]=="ProjectBudgetExceeded"


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--historical",action="store_true",help="load unchanged reader and compiler from the SH1 Git tree")
    parser.add_argument("--output",type=Path,help="write an independent reproduction to this path")
    args=parser.parse_args()
    with TemporaryDirectory(prefix="aura-sh2-observations-") as tmp:
        work=Path(tmp)
        tree=ROOT
        if args.historical:
            tree=work/"sh1"
            archived=subprocess.check_output(["git","archive",BASE,*SOURCES],cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(archived)) as package:
                package.extractall(tree,filter="data")
        data=run(tree,not args.historical,work)
    manual(data)
    if args.output:
        args.output.parent.mkdir(exist_ok=True,parents=True)
        args.output.write_bytes(encode(data)+b"\n")
    else:
        assert data==json.loads(ORACLE.read_bytes()), "SH1 reader/semantic observations differ"
    print(f"Verified {len(data['cases'])} module cases and {len(data['envelopeReader'])} reader/budget cases.")


if __name__=="__main__":
    main()
