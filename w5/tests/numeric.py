"""Standalone numerical qualification for W5. Run from the project root.

python3 -B -m w5.tests.numeric --publish     # publish canonical inputs
python3 -B -m w5.tests.numeric               # build ELF, run and compare observations
"""
import argparse
import hashlib
import json
import platform
import subprocess
from pathlib import Path
from tempfile import TemporaryFile

from w1.wire import cj1
from w2.tests import programs as c


ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "w5/examples/numeric"
ARTIFACTS = ROOT / "w5/artifacts/numeric"
REPORT = ROOT / "w5/tests/numeric-results.json"
EMIT = [{"kind": "Emit", "port": "stdout"}]
ERRORS = {"Overflow": 1, "Underflow": 2, "OutOfRange": 3}
OPS = {
    "u32.add.checked": (1, "Overflow"),
    "u32.sub.checked": (2, "Underflow"),
    "u32.mul.checked": (3, "Overflow"),
    "u32.convert.exact": (4, "OutOfRange"),
    "u8.widen": (5, None),
}
MAX = (1 << 32) - 1


def u8(i):
    return {"u8": i}


def u32(i):
    return {"u32": i}


def match(key, result, arms):
    return c.n(key, "matchResult", result, [
        {"tag": tag, "edge": c.edge(block)} for tag, block in arms
    ])


def hosted(name, funcs):
    return c.package(name, [c.mod("app", funcs)], entry="main", ports=["stdout.bytes/1"])


def bytes_out(values):
    # One port.write call per packet. The host observes and checks every output byte.
    return [
        c.n("bytes", "array.make", {"array": len(values), "element": "U8"}, values),
        c.n("sent", "port.write", c.v("bytes")),
    ]


def writer(name, fields):
    return c.linear(name, [c.param(f, "U8") for f in fields], "Unit",
                    bytes_out([c.p(f) for f in fields]), c.unit(), effects=EMIT)


def for_u8(name, body, outer=False):
    # Exhaust U8 by branching on the Result of increment; index 255 is processed.
    index = c.bp("loop", "index")
    params = [c.param("left", "U8")] if outer else []
    args = [c.p("left"), index] if outer else [index]
    calls = [c.call("visit" + str(i), callee, *args) for i, callee in enumerate(body)]
    blocks = [
        c.block("entry", [], c.br("start", "loop", u8(0))),
        c.block("loop", [*calls, c.n("inc", "u8.add.checked", index, u8(1))],
                match("again", c.v("inc"), [("Ok", "loop"), ("Overflow", "end")]),
                [c.param("index", "U8")]),
        c.block("end", [], c.ret(u8(0)) if name == "main" else c.unit()),
    ]
    return c.fn(name, params, "U8" if name == "main" else "Unit", blocks, effects=EMIT)


def pairs_project():
    funcs = [writer("sample", ["a", "b", "operation", "site", "tag", "payload"])]
    for op, ident, error in (("add", 1, "Overflow"), ("sub", 2, "Underflow"), ("mul", 3, "Overflow")):
        def send(site, tag, payload):
            return c.call("record" + str(tag), "sample", c.p("a"), c.p("b"), u8(ident), u8(site), u8(tag), payload)
        blocks = [
            c.block("entry", [c.n("checked", "u8." + op + ".checked", c.p("a"), c.p("b"))],
                    match("select", c.v("checked"), [("Ok", "ok"), (error, "bad")])),
            c.block("ok", [send(0, 0, c.bp("ok", "value"))], c.unit("okEnd"), [c.param("value", "U8")]),
            c.block("bad", [send(ident, ERRORS[error], u8(0))], c.unit("badEnd")),
        ]
        funcs.append(c.fn(op, [c.param("a", "U8"), c.param("b", "U8")], "Unit", blocks, effects=EMIT))
    funcs.extend([for_u8("row", ["add", "sub", "mul"], outer=True), for_u8("main", ["row"])])
    return hosted("nativePairs", funcs)


def first_error_project():
    # Also execute the *unchanged* pure function body from the frozen W0 fixture.
    source = cj1.data("fixtures/positive/piecewise.json")
    pure = source["modules"][0]["definitions"][0]
    header = writer("sample", ["input", "stream", "site", "tag", "payload"])

    def sample(key, stream, site, tag, value):
        return c.call(key, "sample", c.p("n"), u8(stream), u8(site), u8(tag), value)

    frozen = c.fn("ordinary", [c.param("n", "U8")], "Unit", [
        c.block("entry", [c.call("ordinaryResult", pure["id"], c.p("n"))],
                match("decode", c.v("ordinaryResult"), [("Ok", "ok"), ("Underflow", "under"), ("Overflow", "over")])),
        c.block("ok", [sample("good", 0, 0, 0, c.bp("ok", "result"))], c.unit("finishOk"), [c.param("result", "U8")]),
        c.block("under", [sample("low", 0, 0, 2, u8(0))], c.unit("finishUnder")),
        c.block("over", [sample("high", 0, 0, 1, u8(0))], c.unit("finishOver")),
    ], effects=EMIT)
    trace = c.fn("trace", [c.param("n", "U8")], "Unit", [
        c.block("entry", [c.n("product", "u8.mul.checked", u8(2), c.p("n"))],
                match("checkProduct", c.v("product"), [("Ok", "subtract"), ("Overflow", "productFailed")])),
        c.block("subtract", [c.n("diff", "u8.sub.checked", c.bp("subtract", "p"), u8(1))],
                match("checkDiff", c.v("diff"), [("Ok", "done"), ("Underflow", "diffFailed")]), [c.param("p", "U8")]),
        c.block("productFailed", [sample("atProduct", 1, 1, 1, u8(0))], c.unit("earlyReturn")),
        c.block("diffFailed", [sample("atDiff", 1, 2, 2, u8(0))], c.unit("lateReturn")),
        c.block("done", [sample("valid", 1, 0, 0, c.bp("done", "z"))], c.unit("finish"), [c.param("z", "U8")]),
    ], effects=EMIT)
    return hosted("nativeFirst", [pure, header, frozen, trace, for_u8("main", ["ordinary", "trace"])])


def word_writer():
    # Recover every U32 bit using only frozen Core0 operations. Output has no
    # dependency on host arithmetic or memory reinterpretation.
    power_type = {"array": 32, "element": "U32"}
    powers = {"id": "powers", "kind": "static", "name": "powers", "visibility": "private",
              "type": power_type, "initial": {"array": [u32(1 << i) for i in reversed(range(32))]}}
    emit_bit = writer("emitByte", ["bit"])
    idx, number, power = c.bp("scan", "pos"), c.bp("scan", "left"), c.bp("bit", "power")
    blocks = [
        c.block("entry", [c.n("table", "static.place", {"module": "app", "def": "powers"})],
                c.br("begin", "scan", u32(0), c.p("word"))),
        c.block("scan", [], c.n("fetch", "array.read", c.v("table"), idx, c.edge("bit"), c.edge("end")),
                [c.param("pos", "U32"), c.param("left", "U32")]),
        c.block("bit", [c.n("set", "u32.ge", number, power)],
                c.n("choose", "condbr", c.v("set"), c.edge("one"), c.edge("zero")), [c.param("power", "U32")]),
        c.block("one", [c.call("markOne", "emitByte", u8(1)), c.n("reduce", "u32.sub.checked", number, power)],
                match("reduced", c.v("reduce"), [("Ok", "step"), ("Underflow", "impossible")])),
        c.block("zero", [c.call("markZero", "emitByte", u8(0))], c.br("unchanged", "step", number)),
        c.block("step", [c.n("increment", "u32.add.checked", idx, u32(1))],
                match("incremented", c.v("increment"), [("Ok", "next"), ("Overflow", "impossible")]),
                [c.param("remainder", "U32")]),
        c.block("next", [], c.br("resume", "scan", c.bp("next", "index"), c.bp("step", "remainder")), [c.param("index", "U32")]),
        c.block("impossible", [c.call("witness", "emitByte", u8(255))], c.unit("trapMarker")),
        c.block("end", [], c.unit("finish")),
    ]
    return [powers, emit_bit, c.fn("emitWord", [c.param("word", "U32")], "Unit", blocks, effects=EMIT)]


def vectors():
    frozen = cj1.data("oracle/u32.json")
    extra = {
        "u32.add.checked": [(1, MAX - 1), (MAX - 1, 2), (1 << 31, 1 << 31), (1, 0)],
        "u32.sub.checked": [(0, 0), (1, 0), (MAX - 1, MAX), (1 << 31, 1)],
        "u32.mul.checked": [(0, MAX), (1, MAX), (65535, 65535), (65537, 65536), (MAX, 2)],
        "u32.convert.exact": [(1,), (254,), (257,), (1 << 31,)],
        "u8.widen": [(0,), (1,), (254,)],
    }
    cases = [(v["op"], v["args"]) for v in frozen]
    cases.extend((op, list(args)) for op, args_list in extra.items() for args in args_list)
    return cases


def words_project():
    funcs = [*word_writer(), writer("head", ["case", "operation", "site", "tag"])]
    for op, (ident, error) in OPS.items():
        narrow = op == "u32.convert.exact"
        unary = narrow or op == "u8.widen"
        typ = "U8" if op == "u8.widen" else "U32"
        params = [c.param("case", "U8"), c.param("left", typ)]
        operands = [c.p("left")]
        if not unary:
            params.append(c.param("right", "U32"))
            operands.append(c.p("right"))
        def head(key, site, tag):
            return c.call(key, "head", c.p("case"), u8(ident), u8(site), u8(tag))
        operation = c.n("actual", op, *operands)
        if error is None:
            func = c.linear("check" + str(ident), params, "Unit",
                            [operation, head("success", 0, 0), c.call("bits", "emitWord", c.v("actual"))],
                            c.unit(), effects=EMIT)
        else:
            pure_ok = c.bp("ok", "value")
            extend = [c.n("wide", "u8.widen", pure_ok)] if narrow else []
            blocks = [
                c.block("entry", [operation], match("which", c.v("actual"), [("Ok", "ok"), (error, "failed")])),
                c.block("ok", [*extend, head("success", 0, 0),
                               c.call("bits", "emitWord", c.v("wide") if narrow else pure_ok)],
                        c.unit("accept"), [c.param("value", "U8" if narrow else "U32")]),
                c.block("failed", [head("failure", ident, ERRORS[error]), c.call("empty", "emitWord", u32(0))],
                        c.unit("reject")),
            ]
            func = c.fn("check" + str(ident), params, "Unit", blocks, effects=EMIT)
        funcs.append(func)
    body = []
    for i, (op, args) in enumerate(vectors()):
        lit = u8 if op == "u8.widen" else u32
        body.append(c.call("case" + str(i), "check" + str(OPS[op][0]), u8(i), *[lit(x) for x in args]))
    funcs.append(c.linear("main", [], "U8", body, c.ret(u8(0)), effects=EMIT))
    return hosted("nativeWords", funcs)


PROJECTS = {"pairs": pairs_project, "first": first_error_project, "words": words_project}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(value, expected, context):
    if value != expected:
        raise AssertionError(f"{context}: expected {expected!r}, observed {value!r}")


def check_pairs(raw):
    require(len(raw), 256 * 256 * 3 * 6, "pair record count and framing")
    counts = {op: {"ok": 0, "errors": 0} for op in ("add", "sub", "mul")}
    pos = 0
    for a in range(256):
        for b in range(256):
            for ident, op, val in ((1, "add", a+b), (2, "sub", a-b), (3, "mul", a*b)):
                err = not 0 <= val <= 255
                tag = (2 if val < 0 else 1) if err else 0
                want = bytes([a, b, ident, ident if err else 0, tag, 0 if err else val])
                got = raw[pos:pos+6]
                if got != want:
                    raise AssertionError(f"{op}({a},{b}) at stdout byte {pos}: {got.hex()} != {want.hex()}")
                counts[op]["errors" if err else "ok"] += 1
                pos += 6
    return {"cases": pos // 6, "format": "[a,b,operation,firstFailureSite,errorTag,payload]; ordered a,b,operation",
            "operationSites": {"add": 1, "sub": 2, "mul": 3}, "counts": counts}


def check_first(raw):
    cases = cj1.data("oracle/u8.json")
    require(len(raw), 10 * len(cases), "two five-byte observations per input")
    observed = {"ok": 0, "mul": 0, "sub": 0}
    for i, row in enumerate(cases):
        expected = row["expected"]
        site = {"mul": 1, "sub": 2}.get(expected.get("at"), 0)
        tag = ERRORS.get(expected.get("err"), 0)
        payload = expected.get("ok", 0)
        n = row["n"]
        require(raw[10*i:10*i+10], bytes([n,0,0,tag,payload, n,1,site,tag,payload]), f"2*{n}-1")
        observed[expected.get("at", "ok")] += 1
    return {"cases": len(cases), "counts": observed, "firstFailureSites": {"product": 1, "diff": 2},
            "oracle": "oracle/u8.json", "oracleSHA256": sha((ROOT/"oracle/u8.json").read_bytes()),
            "format": "For each n: [n,0,0,tag,payload] from frozen function; [n,1,site,tag,payload] from source with distinct observable failure edges.",
            "scope": "First site is an explicit source-edge observation in trace(n). The unchanged W0 function exposes only its returned Result."}


def unbounded_oracle(op, args):
    a = args[0]
    if op == "u32.add.checked":
        val = a + args[1]
    elif op == "u32.mul.checked":
        val = a * args[1]
    elif op == "u32.sub.checked":
        val = a - args[1]
    elif op == "u32.convert.exact" and a > 255:
        return {"err": "OutOfRange"}
    else:
        val = a
    if val < 0:
        return {"err": "Underflow"}
    if val > MAX:
        return {"err": "Overflow"}
    return {"ok": val}


def check_words(raw):
    cases = vectors()
    frozen = cj1.data("oracle/u32.json")
    require(len(raw), len(cases)*36, "U32 record framing")
    observations = []
    for i, (op, args) in enumerate(cases):
        row = raw[36*i:36*i+36]
        for bit in row[4:]:
            if bit not in (0, 1):
                raise AssertionError(f"case {i}: non-bit byte {bit} in U32 output")
        word = int("".join(str(b) for b in row[4:]), 2)
        if i < len(frozen):
            exp = frozen[i]["expected"]
            wanted = exp if isinstance(exp, dict) else {"ok": exp}
            require(unbounded_oracle(op, args), wanted, "independent arithmetic versus W0")
        else:
            wanted = unbounded_oracle(op, args)
        ident = OPS[op][0]
        tag = ERRORS.get(wanted.get("err"), 0)
        site = ident if tag else 0
        require(tuple(row[:4]), (i, ident, site, tag), f"{op}{args} result site/tag")
        require(word, wanted.get("ok", 0), f"{op}{args} observed word")
        observations.append({"case": i, "op": op, "args": args,
                             "result": wanted, "observedSite": row[2], "observedTag": row[3], "observedWord": word})
    return {"w0Vectors": len(frozen), "sampledAdditional": len(cases)-len(frozen),
            "oracle": "oracle/u32.json", "oracleSHA256": sha((ROOT/"oracle/u32.json").read_bytes()),
            "format": "[case,operation,firstFailureSite,errorTag] followed by 32 bytes of binary digits, MSB first",
            "vectors": observations}


def run_project(name):
    from w5.driver import build
    from w5.verification import verify_build
    path = SOURCES / (name + ".cj1")
    require(path.read_bytes(), cj1.encode(PROJECTS[name]()), "canonical fixture " + name)
    out = ARTIFACTS / name
    out.mkdir(exist_ok=True, parents=True)
    exe = out / "program"
    manifest = build(path, exe, keep_intermediates=True)
    sidecar = exe.with_name(exe.name + ".manifest.json")
    verified = verify_build(sidecar, expected_build_id=manifest["buildID"], expected_revision=manifest["revision"])
    require(verified["status"], "Accepted", name + " reproduced source closure and ELF")
    raw_hash = sha(exe.read_bytes())
    require(manifest["artifactHash"], "sha256:" + raw_hash, name + " executable identity")
    require(manifest["revision"], json.loads(path.read_bytes())["revisionID"], name + " source revision")
    stdout = out / "stdout.bin"
    # Capture in the native Linux filesystem: DrvFS can take minutes for 196608 tiny writes.
    with TemporaryFile() as stream:
        proc = subprocess.run([str(exe)], cwd=out, env={}, stdin=subprocess.DEVNULL, stdout=stream,
                              stderr=subprocess.PIPE, timeout=45)
        stream.seek(0)
        observed = stream.read()
    require(proc.returncode, 0, name + " exit status")
    require(proc.stderr, b"", name + " stderr")
    checks = {"pairs": check_pairs, "first": check_first, "words": check_words}
    semantics = checks[name](observed)
    stdout.write_bytes(observed)
    return {"name": name, "status": "Accepted", "independentRebuild": verified,
            "source": path.relative_to(ROOT).as_posix(), "elf": exe.relative_to(ROOT).as_posix(),
            "elfSHA256": raw_hash, "sourceSHA256": sha(path.read_bytes()),
            **{k: manifest[k] for k in ("revision", "root", "sirHash", "oirHash", "mirHash", "buildID")},
            "exitCode": proc.returncode, "stderrHex": proc.stderr.hex(), "environment": {},
            "stdout": stdout.relative_to(ROOT).as_posix(), "stdoutBytes": len(observed),
            "stdoutSHA256": sha(observed), **semantics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", action="store_true", help="materialize the three canonical sources")
    args = parser.parse_args()
    if args.publish:
        SOURCES.mkdir(exist_ok=True, parents=True)
        for name, project in PROJECTS.items():
            (SOURCES / (name + ".cj1")).write_bytes(cj1.encode(project()))
        return
    report = {"status": "Accepted", "platform": platform.platform(),
              "distro": platform.freedesktop_os_release()["PRETTY_NAME"],
              "u32Coverage": "13 frozen W0 vectors and selected boundaries",
              "projects": [run_project(name) for name in PROJECTS]}
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf8")
    print(json.dumps({p["name"]: {"exitCode": p["exitCode"], "stdoutBytes": p["stdoutBytes"]} for p in report["projects"]}))


if __name__ == "__main__":
    main()
