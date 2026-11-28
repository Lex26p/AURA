"""Repeat supplemental W7 boundary witnesses on the frozen compiler in Linux.

Both temporary builds are retained, including the input and all intermediate and
validation outputs, as portable compressed bundles in results/edges.json.
"""
import base64
import hashlib
import io
import json
from pathlib import Path
import resource
import tempfile
from unittest.mock import patch
import zipfile

from w1.frontend import load
from w1.wire import cj1, Failure
from w2.semantic import compile_result
from w2.tests import programs as c
from w5.tests.programs import u8, u32
from w6 import harness
from w6.provenance import trust
from w7.memory_cases import marker
from w7.oracle import observe_layers
from w7.runner import identity, qualify

HERE = Path(__file__).resolve().parent
PUBLICATION = [{"kind":"Emit","port":"stdout"}]
PORTS = ["stdout034/1"]
OBS = ("exitCode", "stdoutHex", "stderrHex", "packetsHex")


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def loop_package(initialized):
    initial = [c.n("cell", "stack.place", "U8")]
    if initialized:
        initial.append(c.n("setInitial", "ref.store", c.v("cell"), u8(31)))
    choose = c.fn("select", [c.param("enter", "Bool")], "U8", [
        c.block("init", initial, c.br("start", "header", c.p("enter"))),
        c.block("header", [], c.n("test", "condbr", c.bp("header","again"),
                                  c.edge("body"), c.edge("out")), [c.param("again","Bool")]),
        c.block("body", [c.n("setInLoop","ref.store",c.v("cell"),u8(143))],
                c.br("repeat","header",{"bool":False})),
        c.block("out", [c.n("readAtExit","ref.load",c.v("cell"))], c.ret(c.v("readAtExit"))),
    ])
    nodes = [c.call("zeroIterations","select",{"bool":False}),
             *marker("zero",c.v("zeroIterations")), c.call("oneIteration","select",{"bool":True}),
             *marker("one",c.v("oneIteration"))]
    main = c.linear("run", [], "U8", nodes, c.ret(u8(11)), effects=PUBLICATION)
    return c.one("w7ExtraLoopSeeded" if initialized else "w7ExtraLoopUnset", [choose,main], ports=PORTS)


def record_package():
    project = "w7ExtraNominalAcrossModules"
    parcel = {"nominal":{"module":"shipping","def":"parcel"}}
    fields = [c.param("batch","U32"), c.param("value","U8")]
    relay = c.linear("relay", [c.param("item",parcel)], parcel, [], c.ret(c.p("item")))
    lib = c.mod("shipping", [c.record("parcel",fields),relay], exports=["relay","parcel"])
    read = c.linear("reader",[c.param("slot",c.ref("read","src"))],"U8",
                    [c.n("loaded","ref.load",c.p("slot"))],c.ret(c.v("loaded")),
                    regions=["src"],effects=[c.eff("Read","src")])
    write = c.linear("writer",[c.param("slot",c.ref("write","dst")),c.param("x","U8")],"Unit",
                     [c.n("updated","ref.store",c.p("slot"),c.p("x"))],c.unit(),
                     regions=["dst"],effects=[c.eff("Write","dst")])
    ops = [
        c.n("packed","record.make",parcel,[c.field("batch",u32(3874567890)),c.field("value",u8(82))]),
        c.call("roundtrip","b.relay",c.v("packed"),imported=True),
        c.n("batch","record.field",c.v("roundtrip"),"batch"),c.n("batchValue","ref.load",c.v("batch")),
        c.n("payload","record.field",c.v("roundtrip"),"value"),c.n("payloadValue","ref.load",c.v("payload")),
        c.n("correctBatch","u32.eq",c.v("batchValue"),u32(3874567890)),
    ]
    actions = [c.n("storage","stack.place","U8"),c.n("initial","ref.store",c.v("storage"),c.v("payloadValue"))]
    for ordinal, payload in (("first",None),("second",153)):
        if payload is not None:
            actions.extend([c.n("writeLoan","borrow.write",c.v("storage")),
                            c.call("newValue","writer",c.v("writeLoan"),u8(payload),regions=[("dst","area")]),
                            c.n("writeEnd","borrow.end",c.v("writeLoan"))])
        actions.extend([c.n(ordinal+"Loan","borrow.read",c.v("storage")),
                        c.call(ordinal+"Read","reader",c.v(ordinal+"Loan"),regions=[("src","area")]),
                        c.n(ordinal+"End","borrow.end",c.v(ordinal+"Loan")),
                        *marker(ordinal,c.v(ordinal+"Read"))])
    main = c.fn("run",[],"U8",[
        c.block("enter",ops,c.n("check","condbr",c.v("correctBatch"),c.edge("accepted"),c.edge("bad"))),
        c.block("accepted",actions,c.ret(u8(7),"success")),c.block("bad",[],c.ret(u8(238),"wrongBatch"))],
        regions=["area"],effects=PUBLICATION)
    app = c.mod("app",[main,read,write],imports=[c.link(project,lib,k) for k in ("parcel","relay")])
    return c.package(project,[lib,app],ports=PORTS)


def expectation(exit_code, packets):
    return dict(exitCode=exit_code, packetsHex=packets, stdoutHex="".join(packets), stderrHex="")


def content_bundle(folder):
    stream = io.BytesIO()
    files = {}
    with zipfile.ZipFile(stream,"w") as archive:
        for item in sorted(folder.rglob("*")):
            if item.is_file():
                data = item.read_bytes()
                name = item.relative_to(folder).as_posix()
                files[name] = digest(data)
                info = zipfile.ZipInfo(name, (1980,1,1,0,0,0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100755 if name=="program" else 0o100644) << 16
                archive.writestr(info,data)
    data = stream.getvalue()
    return dict(encoding="zip+base64", files=files, sha256=digest(data),
                data=base64.b64encode(data).decode("ascii"))


def partial_publication(elf, path, package, artifact_hash):
    # Keep W6's actual sandbox, descriptor closure, seccomp, signal policy and
    # deadlines. Only tighten the child's regular-file limit. Linux can commit
    # one byte of a two-byte write at offset zero in a file limited to one byte.
    original = resource.setrlimit
    def tighten(kind, limits):
        if kind == resource.RLIMIT_FSIZE:
            limits = (min(limits[0],1), min(limits[1],1))
        return original(kind,limits)
    image = elf.read_bytes()
    assert digest(image)==artifact_hash
    with patch.object(harness.resource,"setrlimit",tighten):
        actual = harness.run(image,mode="normal")
    dir_ = path/"program.build"
    def load_json(name): return json.loads((dir_/name).read_bytes())
    typed = observe_layers(load_json("sources.json"), load_json("module.sir"), load_json("module.oir"),
                           package["revisionID"], responses=(1,))
    expected = expectation(74,["52"])
    for layer in typed:
        assert {k:layer[k] for k in OBS}==expected, layer
        assert [e["kind"] for e in layer["trace"]].count("external")==1
        assert layer["firstFailure"]["error"]=="ShortWrite",layer["firstFailure"]
    got = dict(exitCode=actual["exitCode"],stdoutHex=actual["stdout"].hex(),stderrHex=actual["stderr"].hex())
    assert got=={k:expected[k] for k in got} and actual["signal"] is None,got
    return dict(rule="stdout034 first write returned 1 of 2; later publication and return suppressed",
                environment={"stdout":"regular file","RLIMIT_FSIZE":1,"seccomp":"w6.harness.confined_exec"},
                independent=expected,actual=got,signal=actual["signal"],
                modelFailure=typed[0]["firstFailure"],artifactHash=artifact_hash)


def positive(folder, package, expected, baseline, partial=False):
    folder.mkdir()
    source, elf = folder/"selected.cj1",folder/"program"
    source.write_bytes(cj1.encode(package))
    report = qualify(source,elf,expected=expected,baseline=baseline)
    if report["status"]!="Accepted":
        raise AssertionError(report["diagnostics"])
    item = {k:report[k] for k in ("validationID","artifactHash","revision","root","buildID","expected","observed","stages")}
    item["sourceHash"] = digest(source.read_bytes())
    if partial:
        item["partialPublication"] = partial_publication(elf,folder,package,report["artifactHash"])
    item["bundle"] = content_bundle(folder)
    return item


def negative(folder):
    package=loop_package(False)
    source=folder/"unset.cj1"
    source.write_bytes(cj1.encode(package))
    frontier=load(source,revision=package["revisionID"])
    try:
        compile_result(frontier)
    except Failure as exc:
        d=exc.item
        assert d["code"]=="Uninitialized" and d["node"]=="readAtExit",d
        return {"expected":"Uninitialized","admittedFrontend":True,"diagnostic":d,
                "root":package["revision"]["root"],"sourceHash":digest(source.read_bytes()),
                "sourceCJ1":json.loads(source.read_bytes()),"executed":False}
    raise AssertionError("read after a potentially empty initialization loop reached SIR")


def main():
    catalog={
        "7":("corpus corpus-types", "Ownership, shared/exclusive/nested loans, independent fields, join, exits, stack/immutable static and bounds; supplemental zero-iteration and one-iteration observations."),
        "8":("corpus historical mutations", "Read-only and write-only foreign functions, read after write, transitive calls, declared contracts, observed ordered packets, closed/short channels; supplemental single-byte stdout034 prefix."),
        "9":("mod", "Two and three modules, external package, qualified bindings, missing and transitive-only imports, stale symbol, private/export, call type and contract, cycle and missing pinned provider."),
        "10":("store", "Stable IDs, immutable CJ1 and SQLite projections, edits and hashes, simultaneous pin and publish, stale writers, recovery/reopen, integrity and index recovery."),
        "11":("coverage corpus mutations abi", "47 catalogued Core0 operations, typed origins, graph dependencies, all intermediate artifacts, independent code decoding, negative mutations."),
        "12":("abi corpus historical", "Spills, stack, register allocation, native instructions and composed programs; supplemental nominal record passes and returns across module boundary with full 32-bit field."),
        "13":("abi historical", "Foreign assembly and C ABI witnesses, 1/6/9 arguments, preserved registers/restored stack, aggregate returns, entry and direct Linux system calls."),
        "14":("corpus coverage", "56 fresh canonical programs, eight accepted stages, externally observed ELF and per-program provenance."),
        "15":("numeric", "Exhaustive U8 pairs, 13 W0 U32, 5,280 seeded arithmetic evaluations, first error, numeric chains and module calls."),
        "16":("corpus", "112 deterministic memory/effect scenarios including 84 semantic rejections and 28 native positive cases."),
        "17":("corpus mutations abi", "Independent admission and observed results. 36 independently detected mutations; none of the modified ELF files executed."),
        "18":("freeze holdout", "Ten independent post-freeze inputs, native observations, unchanged measured producer and operation catalog."),
    }
    links={}
    for section,(refs,claim) in catalog.items():
        links[section]={"claim":claim,"files":{}}
        for name in refs.split():
            path=HERE/"results"/(name+".json")
            raw=path.read_bytes()
            doc=json.loads(raw)
            if "status" in doc: assert doc["status"]=="Accepted",(name,doc["status"])
            links[section]["files"][name+".json"]=digest(raw)
    before=identity()
    baseline=trust()
    with tempfile.TemporaryDirectory(prefix="aura-w7-edges-") as tmp:
        folder=Path(tmp)
        loops=positive(folder/"loop",loop_package(True),expectation(11,["1f00","8f00"]),baseline)
        refused=negative(folder)
        aggregate=positive(folder/"record",record_package(),expectation(7,["5200","9900"]),baseline,partial=True)
    assert before==identity() and baseline==trust()
    report=dict(status="Accepted",compilerAndOracle=before,sections=links,
                loopZeroOrOne=loops,loopUninitialized=refused,crossModuleRecord=aggregate,
                scope="Supplemental witnesses. Counts for sections 14/16/18 are the existing primary corpus counts; these probes are not counted twice.")
    path=HERE/"results/edges.json"
    path.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf8")
    print(json.dumps(dict(status=report["status"],path="w7/results/edges.json",sha256=digest(path.read_bytes()),
                          normal=aggregate["observed"],short=aggregate["partialPublication"]["actual"],
                          loop=loops["observed"],reject=refused["diagnostic"]["code"])),flush=True)


if __name__=="__main__":
    main()

