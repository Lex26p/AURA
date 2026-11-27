"""W8.5 integration checks for the public Frontend route, pinned storage and W2 handoff."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
from time import perf_counter_ns
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from w1 import frontend
from w1.wire import Failure, Where, cj1
from w7.mod_inputs import chain, mutated, seal

REAL = ROOT / "w5/examples/F-modules.cj1"
REAL_ELF = "sha256:66b577962cb9d3cc8ccd3df56796786c5fb4f2dc272fc30b15d269bd268f0625"


def sha(raw):
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(value,ensure_ascii=False,indent=2)+"\n").encode("utf8"))


def inputs():
    p = json.loads(REAL.read_bytes())
    yield "F-modules",REAL.read_bytes(),p["revisionID"],None
    _, p = chain(3)
    yield "three-modules-private-and-public",cj1.encode(p),p["revisionID"],None
    for name, expected in [
        ("without-import","MissingImport"),("private-export","PrivateAccess"),
        ("stale-defid","MissingTarget"),("wrong-kind","InvalidReference"),
        ("public-contract","ContractMismatch"),("cycle","ModuleCycle"),
    ]:
        case = mutated(name)
        yield name,cj1.encode(case),case["revisionID"],expected
    nodes = deepcopy(p)
    app = next(m for m in nodes["modules"] if m["id"] == "app")
    operations = app["definitions"][0]["body"]["blocks"][0]["operations"]
    operations[1]["id"] = operations[0]["id"]
    nodes = seal(nodes)
    yield "duplicate-node-id",cj1.encode(nodes),nodes["revisionID"],"DuplicateID"
    wrong_root = deepcopy(p)
    wrong_root["revision"]["root"] = "sha256:" + "d"*64
    wrong_root["revisionID"] = cj1.digest("revision",wrong_root["revision"])
    yield "damaged-snapshot-root",cj1.encode(wrong_root),wrong_root["revisionID"],"InvalidSnapshot"
    yield "explicit-stale-revision",cj1.encode(p),"sha256:"+"c"*64,"SnapshotChanged"
    changed = deepcopy(p)
    leaf = next(m for m in changed["modules"] if m["id"] == "leaf")
    private = next(d for d in leaf["definitions"] if d["id"] == "secret")
    private["body"]["blocks"][0]["terminator"]["args"] = [{"u8":22}]
    yield "damaged-module-hash",cj1.encode(changed),p["revisionID"],"Integrity"
    for field,value,expected in (("operations",2,"UnsupportedSchema"),("platform","other","UnsupportedProfile")):
        altered = deepcopy(p)
        altered["project"][field] = value
        yield "unsupported-"+field,cj1.encode(altered),p["revisionID"],expected
    head = {"format":"AURA.Store/1","generation":1,"revision":p["revisionID"],"root":p["revision"]["root"]}
    yield "missing-revision-object",cj1.wire(head),p["revisionID"],"MissingObject"
    del head["root"]
    yield "invalid-store-manifest",cj1.wire(head),p["revisionID"],"InvalidManifest"


def outcome(load, path, revision):
    try:
        result = load(path,revision=revision)
        return {"status":"Accepted","w2BytesHash":sha(result.export_result()),"revision":result.revision,
                "root":result.root,"modules":result.inspect()["resolvedModules"]},result
    except Failure as exc:
        return {"status":"Rejected","diagnostic":exc.item},None


def code(observation):
    return observation.get("diagnostic",{}).get("code")


def portable(folder, baseline):
    if not baseline:
        from native.frontend import api
        from native.frontend.api import load
    results = []
    for name,raw,revision,expected in inputs():
        path = folder / (name+".cj1")
        path.write_bytes(raw)
        reference, saved = outcome(frontend.load,path,revision)
        result = {"case":name,"inputSHA256":sha(raw),"expected":expected,"bootstrap":reference}
        expected_status = "Accepted" if expected is None else "Rejected"
        matched = reference["status"] == expected_status and code(reference) == expected
        if not baseline:
            # Catch a silent fallback even if its output would be byte-for-byte identical.
            with ExitStack() as forbidden:
                for module, function in ((api, "reference"), (frontend, "resolve"),
                                         (frontend, "bind_bodies"), (cj1, "decode")):
                    forbidden.enter_context(patch.object(module, function, side_effect=AssertionError(
                            "native route called Bootstrap " + function)))
                native, model = outcome(lambda p, **kw: load(p,mode="native",**kw),path,revision)
            result["native"] = native
            matched = matched and code(native) == expected and native["status"] == reference["status"]
            if name == "damaged-module-hash":
                matched = matched and native["diagnostic"]["module"] == reference["diagnostic"]["module"]
            if expected is not None:
                diagnostic = native.get("diagnostic", {})
                matched = matched and diagnostic.get("revision") == revision and bool(diagnostic.get("rule"))
                comparison_fields = ("code","revision","module","definition","node","field")
                result["differentDiagnosticFields"] = [key for key in comparison_fields
                        if diagnostic.get(key) != reference["diagnostic"].get(key)]
            if saved is not None and model is not None:
                matched = matched and saved.export_result() == model.export_result()
                inspected = model.frontend_inspect()
                refs = inspected["typeReferences"]
                matched = matched and bool(refs) and inspected["diagnostics"] == []
                original = json.loads(raw)
                for ref in refs:
                    item = original
                    for part in ref["path"].split("/")[1:]:
                        item = item[int(part) if isinstance(item,list) else part]
                    matched = matched and ref["revision"] == revision and ref["value"] == item
                result["resolvedTypeReferences"] = len(refs)
                stats = {}
                reply = load(path,revision=revision,mode="compare",stats=stats)
                result["compare"] = {"w2BytesHash":sha(reply.export_result()),"metrics":stats}
                matched = matched and stats["comparison"]["match"] and saved.export_result() == reply.export_result()
                result["nativeBootstrapDecoderDisabled"] = True
                if name == "F-modules":
                    from native.frontend.engine import Image
                    from w2.semantic import compile_result
                    matched = matched and len(refs) == 14
                    altered = {}
                    with patch.object(Image,"bind",side_effect=Failure(
                            "Integrity","binding",Where(revision),"acceptance fault injection")):
                        reference_answer = load(path,revision=revision,mode="compare",stats=altered)
                    result["injectedMismatch"] = altered["comparison"]
                    matched = (matched and not altered["comparison"]["match"]
                               and saved.export_result() == reference_answer.export_result())
                    pinned_stats = {}
                    same_pin = load(path,revision=revision,mode="compare",stats=pinned_stats,
                                    after_pin=lambda: path.write_bytes(b"null"))
                    result["compareAfterSourceReplacement"] = pinned_stats["comparison"]
                    matched = (matched and pinned_stats["comparison"]["match"]
                               and same_pin.export_result() == saved.export_result()
                               and path.read_bytes() == b"null")
                    path.unlink()
                    semantic = compile_result(model)
                    expected_sir = compile_result(saved)
                    matched = matched and semantic.sir_hash == expected_sir.sir_hash
                    result["W2AfterSourceRemoved"] = semantic.sir_hash
        result["status"] = "Accepted" if matched else "Rejected"
        results.append(result)
    return results


def sqlite_pin(work):
    from native.frontend.api import load
    from w7.store import Store
    from w7.store_suite import amend
    _, p = chain(2)
    dbfile = work/"revisions.sqlite"
    with Store(dbfile) as db:
        first = db.publish(cj1.encode(p),expected=None,request_id="initial")
    second = []
    def change_head(*unused):
        with Store(dbfile) as writer:
            second.append(amend(writer,first,72,"change-while-opening"))
    observed = load(dbfile,mode="native",project=first.project,after_pin=change_head)
    if len(second) != 1:
        raise ValueError("pin hook count")
    r2 = second[0]
    if (observed.revision,observed.root,observed.generation) != (first.revision,first.root,first.generation):
        raise ValueError("mixed live HEAD into R1")
    later = load(dbfile,mode="native",project=first.project)
    previous = load(dbfile,mode="bootstrap",project=first.project,revision=first.revision)
    if ((later.revision,later.root,later.generation) != (r2.revision,r2.root,r2.generation)
            or observed.export_result() != previous.export_result()):
        raise ValueError("historical SQLite result differs")
    return {"status":"Accepted","captured":asdict(first),"publishedAfterPin":asdict(r2),
            "firstW2BytesHash":sha(observed.export_result()),"laterW2BytesHash":sha(later.export_result())}


def locked_dependency(work):
    from native.frontend.api import load
    from w7.store import Store
    from w7.store_suite import amend

    provider, app = chain(3,external=True)
    path = work / "external.sqlite"
    with Store(path) as db:
        lib = db.publish(provider,expected=None,request_id="provider")
        pin = db.publish(app,expected=None,request_id="client")
        later = amend(db,lib,99,"provider-updated")
    stats = {}
    current = load(path,project=pin.project,revision=pin.revision,mode="native")
    reference = load(path,project=pin.project,revision=pin.revision,mode="compare",stats=stats)
    revisions = [p["revisionID"] for p in current.model()["packages"]]
    if (revisions != sorted((lib.revision,pin.revision)) or later.revision in revisions
            or not stats["comparison"]["match"] or current.export_result() != reference.export_result()):
        raise ValueError(("lock or W2 handoff mismatch",revisions,stats["comparison"]))
    return {"status":"Accepted","selected":revisions,"newProviderHEAD":later.revision,
            "resolvedModules":current.inspect()["resolvedModules"],"w2BytesHash":sha(current.export_result())}


def decoder_diagnostics(work):
    from native.frontend.api import load

    revision = "sha256:" + "c"*64
    path = work/"bad-input.cj1"
    rows = []
    for raw,expected in ((b'{"a":}',"InvalidCJ1"),(b'{"a":1,"a":2}',"DuplicateKey"),
                         (b'"\xff"',"InvalidUTF8"),(b"["*65+b"]"*65,"ResourceLimitExceeded")):
        path.write_bytes(raw)
        native,_ = outcome(lambda p, **kw: load(p,mode="native",**kw),path,revision)
        baseline,_ = outcome(frontend.load,path,revision)
        diagnostic = native.get("diagnostic",{})
        if diagnostic.get("code") != expected or diagnostic.get("revision") != revision:
            raise ValueError((expected,native))
        offset = (diagnostic.get("actual") or {}).get("offset")
        if type(offset) is not int or not 0 <= offset <= len(raw):
            raise ValueError(("missing diagnostic position",native))
        rows.append({"inputSHA256":sha(raw),"native":diagnostic,"bootstrap":baseline["diagnostic"]})
    return {"status":"Accepted","cases":rows}


def measure(mode):
    from native.frontend.api import load
    from w1 import input as owner
    from w1.resolve import Structure
    metrics = {}
    counts = {"decodeNs":0,"structureNs":0,"resolveNs":0}
    active = set()
    def timed(fn, bucket):
        def wrapped(*args,**kwargs):
            if bucket in active:
                return fn(*args,**kwargs)
            active.add(bucket)
            start = perf_counter_ns()
            try:
                return fn(*args,**kwargs)
            finally:
                counts[bucket] += perf_counter_ns()-start
                active.remove(bucket)
        return wrapped
    with ExitStack() as probes:
        if mode == "bootstrap":
            for module,name,bucket in [
                (cj1,"decode","decodeNs"),(owner,"record","structureNs"),(owner,"shape","structureNs"),
                (Structure,"__init__","resolveNs"),(frontend,"bind_bodies","resolveNs")]:
                probes.enter_context(patch.object(module,name,timed(getattr(module,name),bucket)))
        started = perf_counter_ns()
        obj = load(REAL,mode=mode,stats=metrics)
        wall = perf_counter_ns()-started
    if mode == "native":
        counts = {k:metrics[k] for k in counts}
    if min(counts.values()) <= 0:
        raise ValueError(("missing measurement",counts))
    # Current executable's address-space high-water mark. ru_maxrss can also reflect
    # the larger, soon-to-be-replaced address space of the forked harness process.
    status = Path("/proc/self/status").read_text()
    high_water = next(line.split() for line in status.splitlines() if line.startswith("VmHWM:"))
    if high_water[-1] != "kB":
        raise ValueError(("unexpected Linux VmHWM units",high_water))
    return {"mode":mode,"totalLoadNs":wall,**counts,"peakProcessKiB":int(high_water[1]),
            "resourceMaxRSSKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "w2ResultHash":sha(obj.export_result()),"providerMetrics":metrics}


def performance():
    rows = []
    for mode in ("bootstrap","native"):
        proc = subprocess.run([sys.executable,"-B",__file__,"--measure",mode],
                              cwd=ROOT,capture_output=True,timeout=60)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode()[-1200:])
        rows.append(json.loads(proc.stdout))
    if rows[0]["w2ResultHash"] != rows[1]["w2ResultHash"]:
        raise ValueError("different measured results")
    return {"status":"Accepted","inputSHA256":sha(REAL.read_bytes()),"runs":rows,
            "scope":"One fresh Linux process per mode, same file. Total includes pinning, integrity, marshalling and provider setup. "
                    "Python structural time covers W1 record/schema checks; resolution covers Structure and bind_bodies. "
                    "Native structural and resolution times use the component phase clocks. Peak is Linux VmHWM "
                    "of the measured executable; ru_maxrss is retained separately."}


def compiler(work, retained):
    output = work/"F-modules"
    cmd = ["sh","./aura-core0","build",str(REAL),"--output",str(output),"--frontend","native"]
    proc = subprocess.run(cmd,cwd=ROOT,capture_output=True,timeout=205)
    if proc.returncode:
        raise RuntimeError((proc.returncode,proc.stdout.decode()[-1100:],proc.stderr.decode()[-1100:]))
    report = json.loads(proc.stdout)
    raw_verdict = Path(str(output)+".w7.json").read_bytes()
    full = json.loads(raw_verdict)
    if report["status"] != "Accepted" or full["w6"]["status"] != "Accepted":
        raise ValueError((report, full.get("diagnostics")))
    route = report["frontendProvider"]
    if (route["mode"] != "native" or route["documents"] < 1 or route["hashes"] < 1
            or route["integers"] != 40 or route["selectedSourceHash"] != sha(REAL.read_bytes())):
        raise ValueError(("unexpected public compiler route",route))
    run = subprocess.run([output],capture_output=True,timeout=5)
    if (sha(output.read_bytes()),run.returncode,run.stdout,run.stderr) != (REAL_ELF,109,b"",b""):
        raise ValueError("unexpected F-modules observable")
    retained.parent.mkdir(exist_ok=True,parents=True)
    retained.write_bytes(raw_verdict)
    return {"status":"Accepted","exit":run.returncode,"stdoutHex":run.stdout.hex(),"stderrHex":run.stderr.hex(),
            "elfHash":REAL_ELF,"command":report,"independentW6ID":full["w6"]["validationID"],
            "validationFile":retained.name,"validationFileSHA256":sha(raw_verdict)}


def run(baseline, output):
    with tempfile.TemporaryDirectory(prefix="aura-w85-accept-") as tmp:
        work=Path(tmp)
        rows=portable(work,baseline)
        result={"scope":"W1 portable baseline" if baseline else "W8.5 integrated Frontend",
                "portable":rows}
        if not baseline:
            for name,check in (("sqlite",lambda:sqlite_pin(work)),("dependencyClosure",lambda:locked_dependency(work)),
                               ("decoderDiagnostics",lambda:decoder_diagnostics(work)),
                               ("performance",performance),
                               ("compiler",lambda:compiler(work,output.with_name(output.stem+"-F-modules.w7.json")))):
                try:
                    result[name] = check()
                except Exception as exc:
                    result[name] = {"status":"Rejected","detail":str(exc)}
    result["status"] = "Accepted" if all(r["status"] == "Accepted" for r in rows) and all(
        item["status"] == "Accepted" for item in result.values() if isinstance(item,dict)) else "Rejected"
    return result


if __name__ == "__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output",type=Path)
    ap.add_argument("--python-baseline",action="store_true")
    ap.add_argument("--measure",choices=("bootstrap","native"))
    args=ap.parse_args()
    if args.measure:
        print(json.dumps(measure(args.measure)))
    else:
        if not args.output:
            ap.error("--output is required")
        result=run(args.python_baseline,args.output)
        write(args.output,result)
        print(result["status"],[(x["case"],x["status"]) for x in result["portable"]],flush=True)
        sys.exit(result["status"]!="Accepted")
