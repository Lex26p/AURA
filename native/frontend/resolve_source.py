"""AURA Core0 source construction for the pinned package resolver.

These builders emit ordinary Core0 definitions. Project names, identities, graph
walks, digest recipes and resulting tables are evaluated by the compiled code.
"""
from contextlib import contextmanager

from .source import Fn, MISSING, key

from .abi import (MODULE_COUNT, DEF_COUNT, EXPORT_COUNT, IMPORT_COUNT, ORIGIN_COUNT, MODULES, DEFS, EXPORTS,
                  IMPORTS, ORIGINS, KIND, START, STOP, END, TEXTSTART as TEXT_START, TEXTLEN as TEXT_LEN,
                  TEXT, FAULT, FAULT_DEF, COUNT, DOMAIN_ERROR, EXPECTED, PARTS, SPANS, DIGEST, PACKAGE_COUNT, ROOTS)
VISITED = 120000
ALL_COUNT, ALL_MODULES, REACHABLE, OWNERS = 100040, 100041, 100171, 126200

# Each recipe fragment references captured, validated raw bytes or a fixed
# literal. The host supplies SHA-256 of the concatenation; native code selects
# the entire projection and compares the digest against the selected token.
LITERALS = (
    b"aura:revision:1\0", b"aura:root:1\0", b"aura:record:1\0", b"aura:interface:1\0",
    b'{"kind":"project","value":', b'{"kind":"module","owner":', b',"value":', b"}",
    b'{"codecVersion":1,"module":', b',"opVersion":1,"platform":"linux-x64/1","profile":"Core0","project":',
    b',"slots":[', b'{"definition":', b',"id":', b"],\"typeFacts\":[", b'],"view":',
    b'{"contract":', b',', b'{', b':', b'{"key":', b',"layout":', b',"routes":[',
    b'{"interface":', b',"provider":', b',"slot":', b',"view":', b"]}",
)


def field(f, obj, name):
    return f.call("field", obj, key(name))


def same(f, left, right):
    return f.call("equal", left, right)


def word(f, token, name):
    return f.call("literal", token, key(name))


def read(f, base, i):
    return f.rd(f.add(base, i))


def next_(f, token):
    return read(f, END, token)


@contextmanager
def when(f, test):
    yes, done = f.new("yes"), f.new("join")
    f.branch(test, yes, done)
    f.label(yes)
    yield
    f.jump(done)
    f.label(done)


def return_if(f, test, value):
    yes, no = f.new("early"), f.new("continue")
    f.branch(test, yes, no)
    f.label(yes)
    f.ret(value)
    f.label(no)


def reject(f, test, code, token):
    yes, no = f.new("reject"), f.new("valid")
    f.branch(test, yes, no)
    f.label(yes)
    f.wr(FAULT, token)
    f.ret(code)
    f.label(no)


@contextmanager
def each(f, collection, name):
    """Direct child iterator for an array already admitted by the schema."""
    end = "childLimit" + name
    f.set(end, next_(f, collection))
    f.set(name, f.add(collection, 1))
    head, body, done = f.new("scan"), f.new("item"), f.new("end")
    f.jump(head)
    f.label(head)
    f.branch(f.lt(name, end), body, done)
    f.label(body)
    yield
    f.set(name, next_(f, name))
    f.jump(head)
    f.label(done)


@contextmanager
def indices(f, count, name):
    end = "indexLimit" + name
    f.set(end, count)
    f.set(name, 0)
    head, body, done = f.new("loop"), f.new("step"), f.new("end")
    f.jump(head)
    f.label(head)
    f.branch(f.lt(name, end), body, done)
    f.label(body)
    yield
    f.set(name, f.add(name, 1))
    f.jump(head)
    f.label(done)


def check_call(f, name, *args):
    status = "callStatus"
    f.set(status, f.call(name, *args))
    return_if(f, f.ne(status, 0), status)


def append(f, count_address, start, maximum, values, owner):
    index = "outputIndex"
    f.set(index, f.rd(count_address))
    reject(f, f.ge(index, maximum), 4, owner)
    offset = f.add(start, f.mul(index, len(values)))
    for j, value in enumerate(values):
        f.wr(f.add(offset, j), value)
    f.wr(count_address, f.add(index, 1))


def primitives():
    f = Fn("rOwner", ("module",))
    f.ret(read(f, OWNERS, "module"))
    yield f.done()

    f = Fn("rFind", ("rows", "id"))
    with each(f, "rows", "item"):
        return_if(f, f.ne(same(f, field(f, "item", "id"), "id"), 0), "item")
    f.ret(MISSING)
    yield f.done()


def module_checks():
    f = Fn("rImports", ("module",))
    f.set("defs", field(f, "module", "definitions"))
    f.set("exports", field(f, "module", "exports"))
    f.set("imports", field(f, "module", "imports"))
    check_call(f, "rUnique", "defs")
    check_call(f, "rUnique", "imports")
    with each(f, "exports", "exp"):
        f.set("slot", field(f, "exp", "id"))
        f.set("view", field(f, "exp", "view"))
        reject(f, f.ne(f.call("rExport", "module", "view", "slot"), "exp"), 10, "exp")
        f.set("defn", f.call("rFind", "defs", field(f, "exp", "target")))
        reject(f, f.eq("defn", MISSING), 34, "exp")
        allowed, private = f.new("public"), f.new("private")
        f.branch(f.ne(word(f, field(f, "defn", "visibility"), "public"), 0), allowed, private)
        f.label(private)
        f.wr(FAULT_DEF, field(f, "defn", "id"))
        f.wr(FAULT, field(f, "exp", "target"))
        f.ret(13)
        f.label(allowed)
    check_call(f, "rDirectImports", "module", "imports")
    f.ret(f.call("rAncestors", "module"))
    yield f.done()

    f = Fn("rDirectImports", ("module", "imports"))
    with each(f, "imports", "imp"):
        f.set("provider", f.call("rModule", field(f, "imp", "provider")))
        reject(f, f.eq("provider", MISSING), 33, field(f, "imp", "provider"))
        check_call(f, "rImportOwner", "module", "imp", "provider")
        f.set("exp", f.call("rExport", "provider", field(f, "imp", "view"), field(f, "imp", "slot")))
        reject(f, f.eq("exp", MISSING), 15, "imp")
        f.set("addr", field(f, "imp", "expected"))
        reject(f, f.eq(same(f, field(f, "addr", "module"), field(f, "provider", "id")), 0), 11, "addr")
        reject(f, f.eq(same(f, field(f, "addr", "def"), field(f, "exp", "target")), 0), 34, "addr")
        append(f, IMPORT_COUNT, IMPORTS, 2048, ["module", "imp", "provider"], "imp")
    f.ret(0)
    yield f.done()

    f = Fn("rAncestors", ("module",))
    f.set("ancestor", "module")
    with indices(f, f.rd(ALL_COUNT), "depth"):
        f.set("parent", field(f, "ancestor", "parent"))
        return_if(f, f.eq("parent", MISSING), 0)
        f.set("ancestor", f.call("rModule", "parent"))
        reject(f, f.eq("ancestor", MISSING), 21, "parent")
        reject(f, f.ne(f.call("rOwner", "ancestor"), f.call("rOwner", "module")), 21, "parent")
    f.wr(FAULT, "module")
    f.ret(21)
    yield f.done()

    f = Fn("rReady", ("module",))
    with each(f, field(f, "module", "imports"), "imp"):
        f.set("provider", f.call("rModule", field(f, "imp", "provider")))
        return_if(f, f.eq(read(f, VISITED, "provider"), 0), 0)
    f.ret(1)
    yield f.done()

    f = Fn("rNextModule", ())
    with indices(f, f.rd(ALL_COUNT), "index"):
        f.set("m", read(f, ALL_MODULES, "index"))
        with when(f, f.eq(read(f, VISITED, "m"), 0)):
            # The accepted canonical package orders modules by ID.
            return_if(f, f.ne(f.call("rReady", "m"), 0), "m")
    f.ret(MISSING)
    yield f.done()

    f = Fn("rAddress", ("module", "addr", "kind"))
    f.set("mid", field(f, "addr", "module"))
    f.set("did", field(f, "addr", "def"))
    f.set("dest", "module")
    with when(f, f.eq(same(f, "mid", field(f, "module", "id")), 0)):
        f.set("dest", MISSING)
        with each(f, field(f, "module", "imports"), "imp"):
            f.set("expected", field(f, "imp", "expected"))
            with when(f, f.ne(same(f, field(f, "expected", "module"), "mid"), 0)):
                with when(f, f.ne(same(f, field(f, "expected", "def"), "did"), 0)):
                    f.set("dest", f.call("rModule", "mid"))
        reject(f, f.eq("dest", MISSING), 14, "addr")
    f.set("d", f.call("rDef", "dest", "did"))
    reject(f, f.eq("d", MISSING), 34, "addr")
    f.set("actual", field(f, "d", "kind"))
    with when(f, f.ne("kind", MISSING)):
        reject(f, f.eq(f.call("literal", "actual", "kind"), 0), 12, "addr")
    with when(f, f.eq("kind", MISSING)):
        with when(f, f.eq(word(f, "actual", "enum"), 0)):
            reject(f, f.eq(word(f, "actual", "record"), 0), 12, "addr")
    f.ret(0)
    yield f.done()


def resolver():
    f = Fn("resolve", ())
    f.wr(FAULT_DEF, MISSING)
    with when(f, f.eq(f.rd(PACKAGE_COUNT), 0)):
        f.wr(PACKAGE_COUNT, 1)
        f.wr(ROOTS, 0)
    reject(f, f.ne(f.rd(ROOTS), 0), 18, 0)
    reject(f, f.gt(f.rd(PACKAGE_COUNT), 128), 4, 0)
    check_call(f, "rCanonical")
    for addr in (MODULE_COUNT, DEF_COUNT, EXPORT_COUNT, IMPORT_COUNT, ORIGIN_COUNT, ALL_COUNT):
        f.wr(addr, 0)
    with indices(f, f.rd(PACKAGE_COUNT), "idx"):
        check_call(f, "rIndexPackage", "idx")
    check_call(f, "rClosure")
    check_call(f, "rSortModules")
    with indices(f, f.rd(ALL_COUNT), "idx"):
        f.set("m", read(f, ALL_MODULES, "idx"))
        f.wr(f.add(VISITED, "m"), 0)
        check_call(f, "rImports", "m")
        check_call(f, "rOrigins", "m")
    with indices(f, f.rd(ALL_COUNT), "pass"):
        f.set("m", f.call("rNextModule"))
        cycle, ready = f.new("cycle"), f.new("ready")
        f.branch(f.eq("m", MISSING), cycle, ready)
        f.label(cycle)
        f.ret(f.call("rCycle"))
        f.label(ready)
        f.wr(f.add(VISITED, "m"), 1)
        append(f, MODULE_COUNT, MODULES, 128, ["m"], "m")
        check_call(f, "rOutput", "m")
    with indices(f, f.rd(PACKAGE_COUNT), "pkg"):
        f.set("root", read(f, ROOTS, "pkg"))
        f.set("entryAddr", field(f, field(f, "root", "project"), "entry"))
        f.set("m", f.call("rModule", field(f, "entryAddr", "module")))
        reject(f, f.eq("m", MISSING), 33, "entryAddr")
        reject(f, f.ne(f.call("rOwner", "m"), "root"), 33, "entryAddr")
        check_call(f, "rAddress", "m", "entryAddr", key("function"))
    f.ret(0)
    yield f.done()

    f = Fn("rCycle", ())
    # Every remaining module has a remaining provider. Follow the smallest
    # such provider until an occurrence repeats. The first blocked client can
    # be outside the cycle.
    f.set("current", MISSING)
    with indices(f,f.rd(ALL_COUNT),"i"):
        with when(f,f.eq("current",MISSING)):
            f.set("m",read(f,ALL_MODULES,"i"))
            with when(f,f.eq(read(f,VISITED,"m"),0)):
                f.set("current","m")
    head = f.new("advance")
    f.label(head)
    reject(f,f.eq("current",MISSING),4,0)
    reject(f,f.eq(read(f,VISITED,"current"),2),17,"current")
    f.wr(f.add(VISITED,"current"),2)
    f.set("provider",MISSING)
    with each(f,field(f,"current","imports"),"imp"):
        f.set("m",f.call("rModule",field(f,"imp","provider")))
        with when(f,f.ne(read(f,VISITED,"m"),1)):
            with when(f,f.eq("provider",MISSING)):
                f.set("provider","m")
            with when(f,f.ne(f.call("rModuleBefore","m","provider"),0)):
                f.set("provider","m")
    f.set("current","provider")
    f.jump(head)
    yield f.done()

    f = Fn("rOrigins", ("m",))
    with each(f, field(f, "m", "definitions"), "d"):
        append(f, ORIGIN_COUNT, ORIGINS, 2048, ["m", "d"], "d")
    f.ret(0)
    yield f.done()

    f = Fn("rOutput", ("m",))
    with each(f, field(f, "m", "definitions"), "d"):
        append(f, DEF_COUNT, DEFS, 2048, ["m", "d"], "d")
    f.set("exports", field(f, "m", "exports"))
    with each(f, "exports", "exp"):
        f.wr(f.add(VISITED, "exp"), 0)
    with indices(f, f.call("rLength", "exports"), "count"):
        f.set("exp", f.call("rNextExport", "exports"))
        f.wr(f.add(VISITED, "exp"), 1)
        append(f, EXPORT_COUNT, EXPORTS, 2048, ["m", "exp"], "exp")
    f.ret(0)
    yield f.done()

    f = Fn("validateBodies", ())
    with indices(f, f.rd(DEF_COUNT), "i"):
        f.set("row", f.add(DEFS, f.mul("i",2)))
        check_call(f, "rDefinition", f.rd("row"), f.rd(f.add("row",1)))
    f.ret(0)
    yield f.done()

    f = Fn("rNextExport", ("rows",))
    f.set("best", MISSING)
    with each(f, "rows", "row"):
        with when(f, f.eq(read(f, VISITED, "row"), 0)):
            with when(f, f.eq("best", MISSING)):
                f.set("best", "row")
            f.set("view", field(f, "row", "view"))
            f.set("prev", field(f, "best", "view"))
            with when(f, f.ne(f.call("rLex", "view", "prev"), 0)):
                f.set("best", "row")
            with when(f, f.ne(same(f, "view", "prev"), 0)):
                with when(f, f.ne(f.call("rLex", field(f, "row", "id"), field(f, "best", "id")), 0)):
                    f.set("best", "row")
    f.ret("best")
    yield f.done()

    f = Fn("rProducer", ("body", "id"))
    with each(f, field(f, "body", "blocks"), "blk"):
        f.set("node", f.call("rFind", field(f, "blk", "operations"), "id"))
        return_if(f, f.ne("node", MISSING), "node")
        f.set("term", field(f, "blk", "terminator"))
        return_if(f, f.ne(same(f, field(f, "term", "id"), "id"), 0), "term")
    f.ret(MISSING)
    yield f.done()

    f = Fn("rEdge", ("body", "edge", "implicit"))
    f.set("dest", f.call("rFind", field(f, "body", "blocks"), field(f, "edge", "target")))
    reject(f, f.eq("dest", MISSING), 22, "edge")
    f.set("want", f.call("rLength", field(f, "dest", "parameters")))
    reject(f, f.ne(f.add("implicit", f.call("rLength", field(f, "edge", "args"))), "want"), 12, "edge")
    f.ret(0)
    yield f.done()

    f = Fn("rCall", ("module", "sig", "args"))
    f.set("callee", f.add("args", 1))
    f.set("binding", field(f, "callee", "binding"))
    f.set("dest", "module")
    f.set("did", field(f, "callee", "local"))
    with when(f, f.ne("binding", MISSING)):
        f.set("imp", f.call("rFind", field(f, "module", "imports"), "binding"))
        reject(f, f.eq("imp", MISSING), 14, "callee")
        f.set("dest", f.call("rModule", field(f, "imp", "provider")))
        f.set("did", field(f, field(f, "imp", "expected"), "def"))
    f.set("d", f.call("rDef", "dest", "did"))
    reject(f, f.eq("d", MISSING), 34, "callee")
    reject(f, f.eq(word(f, field(f, "d", "kind"), "function"), 0), 12, "callee")
    f.set("other", field(f, field(f, "d", "body"), "contract"))
    f.set("routes", next_(f, "callee"))
    f.set("regions", field(f, "other", "regions"))
    reject(f, f.ne(f.call("rLength", "routes"), f.call("rLength", "regions")), 12, "routes")
    with each(f, "regions", "reg"):
        f.set("found", 0)
        with each(f, "routes", "bindingRow"):
            with when(f, f.ne(same(f, "reg", field(f, "bindingRow", "formal")), 0)):
                f.set("found", 1)
                reject(f, f.eq(f.call("rContains", field(f, "sig", "regions"),
                                       field(f, "bindingRow", "actual")), 0), 12, "bindingRow")
        reject(f, f.eq("found", 0), 12, "routes")
    reject(f, f.ne(f.call("rLength", next_(f, "routes")),
                   f.call("rLength", field(f, "other", "parameters"))), 12, "args")
    f.ret(0)
    yield f.done()


def bodies():
    import json
    from pathlib import Path
    catalog = json.loads((Path(__file__).resolve().parents[2] / "catalog/operations.json").read_bytes())["operations"]
    f = Fn("rTerm", ("op",))
    for desc in catalog:
        if desc["terminator"]:
            return_if(f, f.ne(word(f, "op", desc["opID"]), 0), 1)
    f.ret(0)
    yield f.done()

    f = Fn("rOp", ("module", "body", "node", "term"))
    f.set("op", field(f, "node", "op"))
    reject(f, f.ne(f.call("rTerm", "op"), "term"), 28, "node")
    reject(f, f.ne(f.call("rProducer", "body", field(f, "node", "id")), "node"), 10, "node")
    f.set("sig", field(f, "body", "contract"))
    f.set("args", field(f, "node", "args"))
    f.set("first", f.add("args", 1))
    f.set("limit", next_(f, "args"))
    f.set("pos", "first")
    head, inside, done = f.new("scan"), f.new("inside"), f.new("done")
    f.jump(head)
    f.label(head)
    f.branch(f.lt("pos", "limit"), inside, done)
    f.label(inside)
    with when(f, f.eq(read(f, KIND, "pos"), 1)):
        f.set("nid", field(f, "pos", "node"))
        with when(f, f.ne("nid", MISSING)):
            f.set("n", f.call("rProducer", "body", "nid"))
            reject(f, f.eq("n", MISSING), 11, "pos")
            reject(f, f.ne(f.call("rTerm", field(f, "n", "op")), 0), 12, "pos")
            reject(f, f.ne(read(f, 24576, field(f, "pos", "slot")), 0), 12, "pos")
        f.set("parm", field(f, "pos", "param"))
        with when(f, f.ne("parm", MISSING)):
            f.set("params", field(f, "sig", "parameters"))
            f.set("bid", field(f, "pos", "block"))
            with when(f, f.ne("bid", MISSING)):
                f.set("blk", f.call("rFind", field(f, "body", "blocks"), "bid"))
                reject(f, f.eq("blk", MISSING), 22, "pos")
                f.set("params", field(f, "blk", "parameters"))
            reject(f, f.eq(f.call("rFind", "params", "parm"), MISSING), 11, "pos")
        f.set("nominal", field(f, "pos", "nominal"))
        with when(f, f.ne("nominal", MISSING)):
            check_call(f, "rAddress", "module", "nominal", MISSING)
    f.set("pos", f.add("pos", 1))
    f.jump(head)
    f.label(done)
    with when(f, f.ne(word(f, "op", "call"), 0)):
        check_call(f, "rCall", "module", "sig", "args")
    check_call(f, "rConstruct", "module", "op", "args")
    check_call(f, "rOpExtras", "module", "body", "op", "args")
    f.ret(f.call("rEdges", "body", "op", "args"))
    yield f.done()

    f = Fn("rConstruct", ("module", "op", "args"))
    f.set("first", f.add("args", 1))
    with when(f, f.ne(word(f, "op", "static.place"), 0)):
        check_call(f, "rAddress", "module", "first", key("static"))
    for op in ("record.make", "enum.make"):
        with when(f, f.ne(word(f, "op", op), 0)):
            f.set("addr", field(f, "first", "nominal"))
            reject(f, f.eq("addr", MISSING), 12, "first")
            check_call(f, "rAddress", "module", "addr", key(op.split(".")[0]))
            f.set("d", f.call("rDef", f.call("rModule", field(f, "addr", "module")), field(f, "addr", "def")))
            if op == "record.make":
                f.set("fields", field(f, "d", "fields"))
                f.set("given", next_(f, "first"))
                reject(f, f.ne(f.call("rLength", "given"), f.call("rLength", "fields")), 23, "given")
                with each(f, "given", "pair"):
                    reject(f, f.eq(f.call("rFind", "fields", field(f, "pair", "field")), MISSING), 23, "pair")
            else:
                reject(f, f.eq(f.call("rContains", field(f, "d", "variants"), next_(f, "first")), 0), 24, "args")
    f.ret(0)
    yield f.done()

    f = Fn("rEdges", ("body", "op", "args"))
    for desc in catalog:
        for i, role in enumerate(desc["wire"]):
            if role == "cases":
                with when(f, f.ne(word(f, "op", desc["opID"]), 0)):
                    check_call(f, "rCaseEdges", "body", f.call("rAt", "args", i),
                               int(desc["opID"] == "matchResult"))
    f.ret(f.call("rDirectEdges","body","op","args"))
    yield f.done()

    f = Fn("rCaseEdges", ("body", "cases", "isResult"))
    with each(f,"cases","case"):
        f.set("implicit",0)
        with when(f,f.ne("isResult",0)):
            f.set("implicit",word(f,field(f,"case","tag"),"Ok"))
        check_call(f,"rEdge","body",field(f,"case","edge"),"implicit")
    f.ret(0)
    yield f.done()

    f = Fn("rDirectEdges", ("body", "op", "args"))
    for desc in catalog:
        if "edge" not in desc["wire"]:
            continue
        op = desc["opID"]
        with when(f, f.ne(word(f,"op",op),0)):
            for i, role in enumerate(desc["wire"]):
                if role == "edge":
                    implicit = int(op == "result.propagate" or op == "array.read" and i == 2)
                    check_call(f,"rEdge","body",f.call("rAt","args",i),implicit)
    f.ret(0)
    yield f.done()

    f = Fn("rDefinition", ("module", "defn"))
    check_call(f, "rDeclTypes", "module", "defn")
    f.set("kind", field(f, "defn", "kind"))
    with when(f, f.ne(word(f, "kind", "record"), 0)):
        check_call(f, "rUnique", field(f, "defn", "fields"))
    with when(f, f.ne(word(f, "kind", "function"), 0)):
        f.set("body", field(f, "defn", "body"))
        f.set("sig", field(f, "body", "contract"))
        check_call(f, "rUnique", field(f, "sig", "parameters"))
        f.set("blocks", field(f, "body", "blocks"))
        check_call(f, "rUnique", "blocks")
        reject(f, f.eq(f.call("rFind", "blocks", field(f, "body", "entry")), MISSING), 22, "body")
        with each(f, "blocks", "blk"):
            check_call(f, "rUnique", field(f, "blk", "parameters"))
            with each(f, field(f, "blk", "operations"), "node"):
                check_call(f, "rOp", "module", "body", "node", 0)
            check_call(f, "rOp", "module", "body", field(f, "blk", "terminator"), 1)
    f.ret(0)
    yield f.done()


def collections():
    f = Fn("rContains", ("rows", "id"))
    with each(f, "rows", "item"):
        return_if(f, f.ne(same(f, "item", "id"), 0), 1)
    f.ret(0)
    yield f.done()

    f = Fn("rLength", ("rows",))
    f.set("length", 0)
    with each(f, "rows", "item"):
        f.set("length", f.add("length", 1))
    f.ret("length")
    yield f.done()

    f = Fn("rAt", ("rows", "index"))
    f.set("offset", 0)
    with each(f, "rows", "item"):
        return_if(f, f.eq("index", "offset"), "item")
        f.set("offset", f.add("offset", 1))
    f.ret(MISSING)
    yield f.done()

    f = Fn("rUnique", ("rows",))
    with each(f, "rows", "item"):
        f.set("id", field(f, "item", "id"))
        reject(f, f.ne(f.call("rFind", "rows", "id"), "item"), 10, "id")
    f.ret(0)
    yield f.done()

    f = Fn("rLex", ("left", "right"))
    f.set("ls", read(f, TEXT_START, "left"))
    f.set("rs", read(f, TEXT_START, "right"))
    f.set("ll", read(f, TEXT_LEN, "left"))
    f.set("rl", read(f, TEXT_LEN, "right"))
    with indices(f, "ll", "i"):
        return_if(f, f.ge("i", "rl"), 0)
        f.set("a", read(f, TEXT, f.add("ls", "i")))
        f.set("b", read(f, TEXT, f.add("rs", "i")))
        return_if(f, f.lt("a", "b"), 1)
        return_if(f, f.gt("a", "b"), 0)
    return_if(f, f.lt("ll", "rl"), 1)
    f.ret(0)
    yield f.done()

    f = Fn("rExport", ("module", "view", "slot"))
    with each(f, field(f, "module", "exports"), "item"):
        with when(f, f.ne(same(f, field(f, "item", "view"), "view"), 0)):
            return_if(f, f.ne(same(f, field(f, "item", "id"), "slot"), 0), "item")
    f.ret(MISSING)
    yield f.done()

    f = Fn("rDef", ("module", "id"))
    f.ret(f.call("rFind", field(f, "module", "definitions"), "id"))
    yield f.done()

    f = Fn("rModule", ("id",))
    with indices(f, f.rd(ALL_COUNT), "index"):
        f.set("module", read(f, ALL_MODULES, "index"))
        return_if(f, f.ne(same(f, field(f, "module", "id"), "id"), 0), "module")
    f.ret(MISSING)
    yield f.done()

    f = Fn("rRegistry", ("mods", "snapshot"))
    f.set("registry", field(f, "snapshot", "identities"))
    with each(f, "registry", "row"):
        check_call(f, "rRegistryRow", "mods", "registry", "row")
    f.set("records", field(f, "snapshot", "records"))
    check_call(f, "rUnique", "records")
    reject(f, f.ne(f.call("rLength", "records"), f.call("rLength", "mods")), 20, "records")
    f.set("liveCount", 0)
    with each(f, "registry", "row"):
        with when(f, f.eq(read(f, KIND, field(f, "row", "live")), 6)):
            f.set("liveCount", f.add("liveCount", 1))
    f.set("actual", 0)
    with each(f, "mods", "module"):
        reject(f, f.eq(f.call("rFind", "records", field(f, "module", "id")), MISSING), 20, "module")
        f.set("actual", f.add(f.add("actual", 1), f.call("rLength", field(f, "module", "definitions"))))
    reject(f, f.ne("actual", "liveCount"), 18, "registry")
    f.ret(0)
    yield f.done()


    f = Fn("rRegistryRow", ("mods","registry","row"))
    f.set("mid", field(f, "row", "module"))
    f.set("did", field(f, "row", "def"))
    f.set("module", f.call("rFind", "mods", "mid"))
    f.set("exists", "module")
    f.set("parent", MISSING)
    with each(f, "registry", "other"):
        with when(f, f.ne(same(f, "mid", field(f, "other", "module")), 0)):
            f.set("od", field(f, "other", "def"))
            with when(f, f.eq("od", MISSING)):
                f.set("parent", "other")
                with when(f, f.eq("did", MISSING)):
                    reject(f, f.ne("row", "other"), 10, "row")
            with when(f, f.ne("did", MISSING)):
                with when(f, f.ne("od", MISSING)):
                    with when(f, f.ne("row", "other")):
                        reject(f, f.ne(same(f, "did", "od"), 0), 10, "row")
    reject(f, f.eq("parent", MISSING), 21, "row")
    with when(f, f.ne("did", MISSING)):
        with when(f, f.ne("module", MISSING)):
            f.set("exists", f.call("rDef", "module", "did"))
    f.set("live", read(f, KIND, field(f, "row", "live")))
    with when(f, f.eq("live", 6)):
        reject(f, f.eq("exists", MISSING), 18, "row")
    with when(f, f.eq("live", 7)):
        reject(f, f.ne("exists", MISSING), 18, "row")
    f.ret(0)
    yield f.done()


def fixed(f, raw):
    f.call("rPart", 16384 + LITERALS.index(raw), len(raw))


def span(f, token):
    f.call("rSpan", token)


def proofs():
    f = Fn("rPart", ("start", "size"))
    f.set("n", f.rd(PARTS))
    with when(f, f.ge("n", 2900)):
        f.wr(PARTS + 1, 4)
    return_if(f, f.ge("n", 2900), 4)
    f.set("p", f.add(SPANS, f.mul("n", 2)))
    f.wr("p", "start")
    f.wr(f.add("p", 1), "size")
    f.wr(PARTS, f.add("n", 1))
    f.ret(0)
    yield f.done()

    f = Fn("rSpan", ("token",))
    f.set("start", read(f, START, "token"))
    f.ret(f.call("rPart", "start", f.sub(read(f, STOP, "token"), "start")))
    yield f.done()

    f = Fn("rFact", ("defn",))
    f.set("isFunction", word(f, field(f, "defn", "kind"), "function"))
    f.set("separate", 0)
    fn, other, begin = f.new("function"), f.new("other"), f.new("fields")
    f.branch(f.ne("isFunction", 0), fn, other)
    f.label(fn)
    fixed(f, b'{"contract":')
    span(f, field(f, field(f, "defn", "body"), "contract"))
    f.set("separate", 1)
    f.jump(begin)
    f.label(other)
    fixed(f, b'{')
    f.label(begin)
    f.set("k", f.add("defn", 1))
    f.set("limit", next_(f, "defn"))
    scan, field_block, done = f.new("scan"), f.new("field"), f.new("finish")
    f.jump(scan)
    f.label(scan)
    f.branch(f.lt("k", "limit"), field_block, done)
    f.label(field_block)
    f.set("valueToken", f.add("k", 1))
    with when(f, f.eq(word(f, "k", "body"), 0)):
        with when(f, f.eq(word(f, "k", "initial"), 0)):
            with when(f, f.ne("separate", 0)):
                fixed(f, b',')
            f.set("separate", 1)
            span(f, "k")
            fixed(f, b':')
            span(f, "valueToken")
    f.set("k", next_(f, "valueToken"))
    f.jump(scan)
    f.label(done)
    fixed(f, b'}')
    f.ret(0)
    yield f.done()

    f = Fn("rViewRecipe", ("project", "imp", "dest"))
    f.set("view", field(f, "imp", "view"))
    fixed(f, b"aura:interface:1\0")
    fixed(f, b'{"codecVersion":1,"module":')
    span(f, field(f, "dest", "id"))
    fixed(f, b',"opVersion":1,"platform":"linux-x64/1","profile":"Core0","project":')
    span(f, field(f, "project", "id"))
    fixed(f, b',"slots":[')
    f.set("separate", 0)
    f.wr(122050, 0)
    with each(f, field(f, "dest", "exports"), "slot"):
        with when(f, f.ne(same(f, field(f, "slot", "view"), "view"), 0)):
            with when(f, f.ne("separate", 0)):
                fixed(f, b',')
            f.set("separate", 1)
            check_call(f,"rSlotRecipe","dest","slot")
    fixed(f, b'],"typeFacts":[')
    check_call(f, "rFacts", "dest")
    fixed(f, b'],"view":')
    span(f, "view")
    fixed(f, b'}')
    f.ret(0)
    yield f.done()

    f = Fn("rSlotRecipe", ("dest","slot"))
    fixed(f, b'{"definition":')
    f.set("d", f.call("rDef", "dest", field(f, "slot", "target")))
    check_call(f, "rFact", "d")
    # The projection visits the complete public declaration except for implementation.
    with when(f, f.ne(word(f, field(f, "d", "kind"), "function"), 0)):
        check_call(f, "rCollect", "dest", field(f, field(f, "d", "body"), "contract"))
    with when(f, f.ne(word(f, field(f, "d", "kind"), "record"), 0)):
        check_call(f, "rCollect", "dest", field(f, "d", "fields"))
    with when(f, f.ne(word(f, field(f, "d", "kind"), "static"), 0)):
        check_call(f, "rCollect", "dest", field(f, "d", "type"))
    fixed(f, b',"id":')
    span(f, field(f, "slot", "id"))
    fixed(f, b'}')
    f.ret(0)
    yield f.done()

    f = Fn("rCollect", ("owner", "rootToken"))
    f.set("pos", "rootToken")
    f.set("limit", next_(f, "rootToken"))
    test, item, end = f.new("next"), f.new("item"), f.new("end")
    f.jump(test)
    f.label(test)
    f.branch(f.lt("pos", "limit"), item, end)
    f.label(item)
    with when(f, f.eq(read(f, KIND, "pos"), 1)):
        f.set("addr", field(f, "pos", "nominal"))
        with when(f, f.ne("addr", MISSING)):
            check_call(f, "rAddress", "owner", "addr", MISSING)
            f.set("seen", 0)
            f.set("mid", field(f, "addr", "module"))
            f.set("did", field(f, "addr", "def"))
            with indices(f, f.rd(122050), "i"):
                f.set("other", read(f, 122051, "i"))
                with when(f, f.ne(same(f, "mid", field(f, "other", "module")), 0)):
                    with when(f, f.ne(same(f, "did", field(f, "other", "def")), 0)):
                        f.set("seen", 1)
            with when(f, f.eq("seen", 0)):
                append(f, 122050, 122051, 2048, ["addr"], "addr")
    f.set("pos", f.add("pos", 1))
    f.jump(test)
    f.label(end)
    f.ret(0)
    yield f.done()

    f = Fn("rFacts", ("owner",))
    f.set("i", 0)
    test, item, emit = f.new("next"), f.new("item"), f.new("emit")
    f.jump(test)
    f.label(test)
    f.branch(f.lt("i", f.rd(122050)), item, emit)
    f.label(item)
    f.set("addr", read(f, 122051, "i"))
    f.wr(f.add(124100, "i"), 0)
    with when(f, f.ne(same(f, field(f, "owner", "id"), field(f, "addr", "module")), 0)):
        f.set("d", f.call("rDef", "owner", field(f, "addr", "def")))
        f.set("fields", field(f, "d", "fields"))
        with when(f, f.ne("fields", MISSING)):
            check_call(f, "rCollect", "owner", "fields")
    f.set("i", f.add("i", 1))
    f.jump(test)
    f.label(emit)
    with indices(f, f.rd(122050), "index"):
        with when(f, f.ne("index", 0)):
            fixed(f, b',')
        f.set("best", f.call("rNextFact"))
        f.wr(f.add(124100, "best"), 1)
        check_call(f, "rOneFact", "owner", read(f, 122051, "best"))
    f.ret(0)
    yield f.done()

    f = Fn("rNextFact", ())
    f.set("best", MISSING)
    with indices(f, f.rd(122050), "j"):
        with when(f, f.eq(read(f, 124100, "j"), 0)):
            with when(f, f.eq("best", MISSING)):
                f.set("best", "j")
            f.set("a", read(f, 122051, "j"))
            f.set("b", read(f, 122051, "best"))
            f.set("ma", field(f, "a", "module"))
            f.set("mb", field(f, "b", "module"))
            with when(f, f.ne(f.call("rLex", "ma", "mb"), 0)):
                f.set("best", "j")
            with when(f, f.ne(same(f, "ma", "mb"), 0)):
                with when(f, f.ne(f.call("rLex", field(f, "a", "def"), field(f, "b", "def")), 0)):
                    f.set("best", "j")
    f.ret("best")
    yield f.done()

    f = Fn("rOneFact", ("owner", "addr"))
    fixed(f, b'{"key":')
    span(f, "addr")
    local, foreign = f.new("local"), f.new("foreign")
    f.branch(f.ne(same(f, field(f, "owner", "id"), field(f, "addr", "module")), 0), local, foreign)
    f.label(local)
    fixed(f, b',"layout":')
    span(f, f.call("rDef", "owner", field(f, "addr", "def")))
    fixed(f, b'}')
    f.ret(0)
    f.label(foreign)
    fixed(f, b',"routes":[')
    f.set("comma", 0)
    with each(f, field(f, "owner", "imports"), "imp"):
        f.set("want", field(f, "imp", "expected"))
        with when(f, f.ne(same(f, field(f, "addr", "module"), field(f, "want", "module")), 0)):
            with when(f, f.ne(same(f, field(f, "addr", "def"), field(f, "want", "def")), 0)):
                with when(f, f.ne("comma", 0)):
                    fixed(f, b',')
                f.set("comma", 1)
                for prefix, name in [(b'{"interface":',"interface"), (b',"provider":',"provider"),
                                     (b',"slot":',"slot"), (b',"view":',"view")]:
                    fixed(f, prefix)
                    span(f, field(f, "imp", name))
                fixed(f, b'}')
    fixed(f, b"]}")
    f.ret(0)
    yield f.done()

    f = Fn("prepareProof", ("ordinal",))
    f.wr(PARTS, 0)
    f.wr(PARTS + 1, 0)
    f.wr(DOMAIN_ERROR, 19)
    f.set("cursor", "ordinal")
    with indices(f, f.rd(PACKAGE_COUNT), "p"):
        f.set("root", read(f, ROOTS, "p"))
        f.set("snap", field(f, "root", "snapshot"))
        f.set("size", f.add(3, f.add(f.call("rLength", field(f, "root", "modules")),
                                      f.call("rLength", field(f, "snap", "locks")))))
        found, advance = f.new("found"), f.new("advance")
        f.branch(f.lt("cursor","size"),found,advance)
        f.label(found)
        f.ret(f.call("rPackageProof","root","cursor"))
        f.label(advance)
        f.set("cursor", f.sub("cursor","size"))
    return_if(f, f.ge("cursor", f.rd(IMPORT_COUNT)), 0)
    f.set("offset", f.add(IMPORTS, f.mul("cursor", 3)))
    f.ret(f.call("rViewProof", f.rd(f.add("offset", 1)), f.rd(f.add("offset", 2))))
    yield f.done()

    f = Fn("rViewProof", ("item","dest"))
    f.wr(EXPECTED, field(f, "item", "interface"))
    f.wr(DOMAIN_ERROR, 16)
    reject(f, f.eq(f.call("rExport", "dest", field(f,"item","view"), field(f,"item","slot")), MISSING), 15, "item")
    f.set("project", field(f, f.call("rOwner","dest"),"project"))
    check_call(f, "rViewRecipe", "project", "item", "dest")
    reject(f, f.ne(f.rd(PARTS + 1), 0), 4, "item")
    f.ret(257)
    yield f.done()

    f = Fn("rPackageProof", ("root","ordinal"))
    f.set("project", field(f, "root", "project"))
    f.set("modList", field(f, "root", "modules"))
    f.set("snap", field(f, "root", "snapshot"))
    f.set("rev", field(f, "root", "revision"))
    with when(f, f.eq("ordinal", 0)):
        f.wr(EXPECTED, field(f, "root", "revisionID"))
        fixed(f, b"aura:revision:1\0")
        span(f, "rev")
    with when(f, f.eq("ordinal", 1)):
        f.wr(EXPECTED, field(f, "rev", "root"))
        f.wr(DOMAIN_ERROR, 18)
        fixed(f, b"aura:root:1\0")
        span(f, "snap")
    with when(f, f.eq("ordinal", 2)):
        f.wr(EXPECTED, field(f, "snap", "project"))
        fixed(f, b"aura:record:1\0")
        fixed(f, b'{"kind":"project","value":')
        span(f, "project")
        fixed(f, b'}')
    with when(f, f.ge("ordinal", 3)):
        f.set("i", f.sub("ordinal", 3))
        f.set("n", f.call("rLength","modList"))
        module, imp, complete = f.new("module"), f.new("import"), f.new("complete")
        f.branch(f.lt("i", "n"), module, imp)
        f.label(module)
        f.set("m", f.call("rAt","modList","i"))
        f.set("record", f.call("rFind", field(f, "snap", "records"), field(f, "m", "id")))
        f.wr(EXPECTED, field(f, "record", "hash"))
        fixed(f, b"aura:record:1\0")
        fixed(f, b'{"kind":"module","owner":')
        span(f, field(f, "project", "id"))
        fixed(f, b',"value":')
        span(f, "m")
        fixed(f, b'}')
        f.jump(complete)
        f.label(imp)
        f.set("j", f.sub("i", "n"))
        f.set("lock", f.call("rAt",field(f,"snap","locks"),"j"))
        f.ret(f.call("rViewProof", "lock", f.call("rModule", field(f, "lock","module"))))
        f.label(complete)
    reject(f, f.ne(f.rd(PARTS + 1), 0), 4, 0)
    f.ret(257)
    yield f.done()

    f = Fn("rHex", ("octet",))
    with when(f, f.ge("octet", 97)):
        return_if(f, f.le("octet", 102), f.sub("octet", 87))
    with when(f, f.ge("octet", 48)):
        return_if(f, f.le("octet", 57), f.sub("octet", 48))
    f.ret(256)
    yield f.done()

    f = Fn("compareProof", ())
    f.set("token", f.rd(EXPECTED))
    f.set("error", f.rd(DOMAIN_ERROR))
    reject(f, f.ne(read(f, TEXT_LEN, "token"), 71), "error", "token")
    f.set("start", f.add(TEXT, read(f, TEXT_START, "token")))
    for i, octet in enumerate(b"sha256:"):
        reject(f, f.ne(f.rd(f.add("start", i)), octet), "error", "token")
    f.set("start", f.add("start", 7))
    with indices(f, 32, "i"):
        f.set("hi", f.call("rHex", f.rd("start")))
        f.set("lo", f.call("rHex", f.rd(f.add("start", 1))))
        reject(f, f.ge("lo", 16), "error", "token")
        reject(f, f.ne(f.add(f.mul("hi", 16), "lo"), read(f, DIGEST, "i")), "error", "token")
        f.set("start", f.add("start", 2))
    f.ret(0)
    yield f.done()


def definitions():
    return [*primitives(), *collections(), *module_checks(), *bodies(), *resolver(), *proofs(),
            *ordering(), *declarations(), *packages()]


def declarations():
    import json
    from pathlib import Path
    catalog = Path(__file__).resolve().parents[2] / "catalog"
    operations = json.loads((catalog/"operations.json").read_bytes())["operations"]
    forms = json.loads((catalog/"results.json").read_bytes())["forms"]
    form_id = {form["id"]: i+1 for i,form in enumerate(forms)}

    f = Fn("rForm", ("token",))
    for name, number in form_id.items():
        return_if(f, f.ne(word(f, "token", name), 0), number)
    f.ret(0)
    yield f.done()

    f = Fn("rOpForm", ("op",))
    for op in operations:
        if op["result"] in form_id:
            return_if(f, f.ne(word(f, "op", op["opID"]), 0), form_id[op["result"]])
    f.ret(0)
    yield f.done()

    f = Fn("rErrorTag", ("form", "tag"))
    for number, form in enumerate(forms, 1):
        with when(f, f.eq("form", number)):
            for error in form["errors"]:
                return_if(f, f.ne(word(f, "tag", error), 0), 1)
    f.ret(0)
    yield f.done()

    f = Fn("rTagCount", ("form",))
    for number, form in enumerate(forms, 1):
        return_if(f, f.eq("form", number), len(form["errors"]))
    f.ret(0)
    yield f.done()

    f = Fn("rDeclTypes", ("module", "defn"))
    f.set("regions", field(f, field(f, field(f, "defn", "body"), "contract"), "regions"))
    f.set("pos", "defn")
    f.set("end", next_(f, "defn"))
    test, body, done = f.new("test"), f.new("item"), f.new("end")
    f.jump(test)
    f.label(test)
    f.branch(f.lt("pos", "end"), body, done)
    f.label(body)
    with when(f, f.eq(read(f, KIND, "pos"), 1)):
        f.set("ref", field(f, "pos", "nominal"))
        with when(f, f.ne("ref", MISSING)):
            check_call(f, "rAddress", "module", "ref", MISSING)
        f.set("region", field(f, "pos", "region"))
        with when(f, f.ne("region", MISSING)):
            reject(f, f.eq("regions", MISSING), 11, "region")
            reject(f, f.eq(f.call("rContains", "regions", "region"), 0), 11, "region")
        check_call(f, "rConstant", "module", "pos")
    f.set("pos", f.add("pos", 1))
    f.jump(test)
    f.label(done)
    f.ret(0)
    yield f.done()

    f = Fn("rConstant", ("module", "obj"))
    for kind in ("record","enum"):
        f.set("addr", field(f, "obj", kind))
        with when(f, f.ne("addr", MISSING)):
            check_call(f, "rAddress", "module", "addr", key(kind))
            f.set("d", f.call("rDef", f.call("rModule", field(f, "addr", "module")), field(f, "addr", "def")))
            if kind == "enum":
                reject(f, f.eq(f.call("rContains", field(f, "d", "variants"), field(f, "obj", "variant")), 0), 24, "obj")
            else:
                f.set("given", field(f, "obj", "fields"))
                f.set("fields", field(f, "d", "fields"))
                reject(f, f.ne(f.call("rLength", "given"), f.call("rLength", "fields")), 23, "obj")
                with each(f, "given", "pair"):
                    reject(f, f.eq(f.call("rFind", "fields", field(f, "pair", "field")), MISSING), 23, "pair")
    f.set("err", field(f, "obj", "err"))
    with when(f, f.ne("err", MISSING)):
        reject(f, f.eq(f.call("rErrorTag", f.call("rForm", field(f, "obj", "form")), "err"), 0), 27, "obj")
    f.ret(0)
    yield f.done()

    f = Fn("rRoleOrder", ("op", "args"))
    for desc in operations:
        special = {"cases":6, "regions":3, "mappings":7, "fields":8}
        indexes = [(i, special[role]) for i, role in enumerate(desc["wire"]) if role in special]
        if indexes:
            with when(f, f.ne(word(f, "op", desc["opID"]), 0)):
                for i, role in indexes:
                    check_call(f, "rOrdered", f.call("rAt", "args", i), role)
    f.ret(0)
    yield f.done()

    f = Fn("rOpExtras", ("module", "body", "op", "args"))
    f.set("first", f.add("args", 1))
    check_call(f,"rRoleOrder","op","args")
    with when(f, f.ne(word(f, "op", "result.err"), 0)):
        reject(f, f.eq(f.call("rErrorTag", f.call("rForm", "first"), next_(f, "first")), 0), 27, "args")
    for op, port in (("port.emit034","stdout034/1"), ("port.write","stdout.bytes/1")):
        with when(f, f.ne(word(f, "op", op), 0)):
            f.set("ports", field(f, field(f, f.call("rOwner", "module"), "project"), "ports"))
            f.set("found", 0)
            with each(f, "ports", "port"):
                with when(f, f.ne(word(f, "port", port), 0)):
                    f.set("found", 1)
            reject(f, f.eq("found", 0), 11, "args")
    for op in ("result.propagate", "matchResult", "enum.match", "record.field"):
        yes, no = "projection", f.new("next")
        f.branch(f.ne(word(f,"op",op),0),yes,no)
        f.label(no)
    f.ret(0)
    f.label("projection")
    check_call(f, "rDeclared", "module", "body", "first")
    f.ret(f.call("rProjection", "module", "body", "op", "args"))
    yield f.done()

    yield from declared_forms(forms)


def packages():
    f = Fn("rIndexPackage", ("index",))
    f.set("root", read(f, ROOTS, "index"))
    reject(f, f.ge("root", f.rd(COUNT)), 18, 0)
    with when(f, f.ne("index", 0)):
        reject(f, f.ne("root", next_(f, read(f, ROOTS, f.sub("index",1)))), 18, 0)
    with when(f, f.eq(f.add("index",1), f.rd(PACKAGE_COUNT))):
        reject(f, f.ne(next_(f,"root"), f.rd(COUNT)), 18, "root")
    f.set("project",field(f,"root","project"))
    f.set("pid",field(f,"project","id"))
    f.set("rid",field(f,"root","revisionID"))
    f.set("rev",field(f,"root","revision"))
    reject(f,f.eq(same(f,"pid",field(f,"rev","project")),0),18,"rev")
    with indices(f,"index","earlier"):
        f.set("other",read(f,ROOTS,"earlier"))
        reject(f,f.ne(same(f,"pid",field(f,field(f,"other","project"),"id")),0),18,"root")
        reject(f,f.ne(same(f,"rid",field(f,"other","revisionID")),0),18,"root")
    f.set("mods", field(f,"root","modules"))
    f.set("snap", field(f,"root","snapshot"))
    reject(f,f.eq(f.call("rLength","mods"),0),20,"mods")
    check_call(f,"rUnique","mods")
    check_call(f,"rRegistry","mods","snap")
    with each(f,"mods","mod"):
        f.set("id",field(f,"mod","id"))
        reject(f,f.ne(f.call("rModule","id"),MISSING),18,"id")
        append(f,ALL_COUNT,ALL_MODULES,128,["mod"],"mod")
        f.wr(f.add(OWNERS,"mod"),"root")
    f.ret(0)
    yield f.done()

    f = Fn("rPackageFor", ("revision",))
    with indices(f,f.rd(PACKAGE_COUNT),"i"):
        return_if(f,f.ne(same(f,field(f,read(f,ROOTS,"i"),"revisionID"),"revision"),0),"i")
    f.ret(MISSING)
    yield f.done()

    f = Fn("rClosure", ())
    with indices(f, f.rd(PACKAGE_COUNT), "p"):
        f.wr(f.add(REACHABLE,"p"), 0)
    f.wr(REACHABLE,1)
    with indices(f, f.rd(PACKAGE_COUNT), "iteration"):
        with indices(f,f.rd(PACKAGE_COUNT),"p"):
            with when(f,f.eq(read(f,REACHABLE,"p"),1)):
                f.wr(f.add(REACHABLE,"p"),2)
                f.set("locks",field(f,field(f,read(f,ROOTS,"p"),"snapshot"),"locks"))
                with each(f,"locks","lock"):
                    check_call(f,"rCheckLock","lock")
    with indices(f,f.rd(PACKAGE_COUNT),"p"):
        reject(f,f.ne(read(f,REACHABLE,"p"),2),18,read(f,ROOTS,"p"))
    f.ret(0)
    yield f.done()

    f = Fn("rCheckLock", ("lock",))
    f.set("i",f.call("rPackageFor",field(f,"lock","revision")))
    reject(f,f.eq("i",MISSING),20,"lock")
    with when(f,f.eq(read(f,REACHABLE,"i"),0)):
        f.wr(f.add(REACHABLE,"i"),1)
    f.set("root",read(f,ROOTS,"i"))
    reject(f,f.eq(same(f,field(f,"lock","project"),field(f,field(f,"root","project"),"id")),0),18,"lock")
    f.set("dest",f.call("rModule",field(f,"lock","module")))
    reject(f,f.eq("dest",MISSING),33,"lock")
    reject(f,f.ne(f.call("rOwner","dest"),"root"),33,"lock")
    f.ret(0)
    yield f.done()

    f = Fn("rImportOwner", ("module","imp","dest"))
    f.set("own",f.call("rOwner","module"))
    f.set("their",f.call("rOwner","dest"))
    f.set("dependency",field(f,"imp","dependency"))
    local, locked = f.new("local"), f.new("locked")
    f.branch(f.eq("dependency",MISSING),local,locked)
    f.label(local)
    reject(f,f.ne("own","their"),33,"imp")
    f.ret(0)
    f.label(locked)
    f.set("match",MISSING)
    with each(f,field(f,field(f,"own","snapshot"),"locks"),"lock"):
        with when(f,f.ne(same(f,field(f,"lock","dependency"),"dependency"),0)):
            f.set("match","lock")
    reject(f,f.eq("match",MISSING),14,"dependency")
    reject(f,f.eq(same(f,field(f,"match","project"),field(f,field(f,"their","project"),"id")),0),11,"imp")
    for src, dest in (("module","provider"), ("view","view"), ("slot","slot"), ("interface","interface")):
        reject(f,f.eq(same(f,field(f,"match",src),field(f,"imp",dest)),0),16,"imp")
    f.ret(0)
    yield f.done()

    f = Fn("rModuleBefore", ("a","b"))
    f.set("pa",field(f,field(f,f.call("rOwner","a"),"project"),"id"))
    f.set("pb",field(f,field(f,f.call("rOwner","b"),"project"),"id"))
    return_if(f,f.eq(same(f,"pa","pb"),0),f.call("rLex","pa","pb"))
    f.ret(f.call("rLex",field(f,"a","id"),field(f,"b","id")))
    yield f.done()

    f = Fn("rSortModules", ())
    f.set("n",f.rd(ALL_COUNT))
    with indices(f,"n","iteration"):
        f.set("changed",0)
        with indices(f,f.sub("n",1),"i"):
            f.set("j",f.add("i",1))
            f.set("a",read(f,ALL_MODULES,"i"))
            f.set("b",read(f,ALL_MODULES,"j"))
            with when(f,f.ne(f.call("rModuleBefore","b","a"),0)):
                f.wr(f.add(ALL_MODULES,"i"),"b")
                f.wr(f.add(ALL_MODULES,"j"),"a")
                f.set("changed",1)
        return_if(f,f.eq("changed",0),0)
    f.ret(0)
    yield f.done()


def declared_forms(forms):
    #Scratch belongs to this invocation. The language has no recursive calls.
    owner, typ, form, stack, nfields = 128255,128256,128257,128300,128258
    f = Fn("rNominal", ("module","addr","kind","useSite"))
    f.set("status",f.call("rAddress",f.rd(owner),"addr","kind"))
    reject(f,f.ne("status",0),"status","useSite")
    f.set("dest",f.call("rModule",field(f,"addr","module")))
    with when(f,f.ne("dest","module")):
        f.set("d",f.call("rDef","dest",field(f,"addr","def")))
        reject(f, f.eq(word(f, field(f,"d","visibility"), "public"), 0), 13, "useSite")
    f.set("status",f.call("rAddress","module","addr","kind"))
    reject(f,f.ne("status",0),"status","useSite")
    f.ret(0)
    yield f.done()

    f = Fn("rDeclared", ("module","body","operand"))
    f.wr(owner, "module")
    f.wr(typ, MISSING)
    f.wr(form, 0)
    f.wr(nfields, 0)
    f.set("cur", "operand")
    f.set("steps", 0)
    test, node, arg, finish = f.new("test"),f.new("node"),f.new("arg"),f.new("finish")
    f.jump(test)
    f.label(test)
    f.set("nid", field(f, "cur", "node"))
    f.branch(f.ne("nid", MISSING), node, arg)
    f.label(node)
    reject(f, f.ge("steps", f.rd(COUNT)), 12, "cur")
    f.set("steps", f.add("steps", 1))
    f.set("n", f.call("rProducer", "body", "nid"))
    reject(f, f.eq("n", MISSING), 11, "cur")
    f.set("op", field(f, "n", "op"))
    f.set("a", field(f, "n", "args"))
    f.set("first", f.add("a", 1))
    next_node = f.new("follow")
    for op in ("copy","move","borrow.read","borrow.write","ref.load","record.field"):
        more = f.new("more")
        f.branch(f.ne(word(f, "op", op), 0), next_node if op!="record.field" else "pushField", more)
        f.label(more)
    check_call(f, "rBaseType", "module","op","first")
    f.jump(finish)
    f.label("pushField")
    append(f, nfields, stack, 2048, [next_(f,"first")], "first")
    f.jump(next_node)
    f.label(next_node)
    f.set("cur", "first")
    f.jump(test)
    f.label(arg)
    f.set("param", field(f, "cur", "param"))
    with when(f, f.ne("param", MISSING)):
        f.set("params", field(f, field(f, "body", "contract"), "parameters"))
        f.set("bid", field(f, "cur", "block"))
        with when(f, f.ne("bid", MISSING)):
            f.set("blk", f.call("rFind", field(f, "body", "blocks"), "bid"))
            reject(f, f.eq("blk", MISSING), 22, "cur")
            f.set("params", field(f, "blk", "parameters"))
        f.set("p", f.call("rFind", "params", "param"))
        reject(f, f.eq("p", MISSING), 11, "cur")
        f.wr(typ, field(f, "p", "type"))
    f.label(finish)
    check_call(f,"rProjectChain","module","operand")
    f.set("formName", field(f, f.rd(typ), "result"))
    with when(f, f.ne("formName", MISSING)):
        f.wr(form, f.call("rForm","formName"))
    f.ret(0)
    yield f.done()

    f = Fn("rBaseType", ("module","op","first"))
    for op in ("stack.place","record.make","enum.make","array.make"):
        with when(f, f.ne(word(f, "op", op), 0)):
            f.wr(typ, "first")
    with when(f, f.ne(word(f, "op", "static.place"), 0)):
        f.set("dest", f.call("rModule", field(f, "first", "module")))
        f.wr(owner, "dest")
        f.wr(typ, field(f, f.call("rDef", "dest", field(f,"first","def")), "type"))
    with when(f, f.ne(word(f, "op", "call"), 0)):
        check_call(f,"rCallType","module","first")
    f.wr(form, f.call("rOpForm", "op"))
    for op in ("result.ok", "result.err"):
        with when(f, f.ne(word(f, "op", op), 0)):
            f.wr(form, f.call("rForm", "first"))
    f.ret(0)
    yield f.done()

    f = Fn("rCallType", ("module","first"))
    f.set("dest", "module")
    f.set("did", field(f, "first", "local"))
    f.set("binding", field(f, "first", "binding"))
    with when(f, f.ne("binding", MISSING)):
        f.set("imp", f.call("rFind", field(f, "module", "imports"), "binding"))
        reject(f, f.eq("imp", MISSING), 14, "first")
        f.set("dest", f.call("rModule", field(f,"imp","provider")))
        f.set("did", field(f, field(f,"imp","expected"), "def"))
    f.wr(owner, "dest")
    f.set("d", f.call("rDef", "dest", "did"))
    f.wr(typ, field(f, field(f, field(f, "d", "body"), "contract"), "result"))
    f.ret(0)
    yield f.done()

    f = Fn("rProjectChain", ("module","useSite"))
    head, unwrap, fields, select, done = (f.new(s) for s in ("head","unwrap","fields","select","finish"))
    f.jump(head)
    f.label(head)
    f.set("ref", field(f, f.rd(typ), "ref"))
    f.branch(f.ne("ref", MISSING), unwrap, fields)
    f.label(unwrap)
    f.wr(typ, field(f, f.rd(typ), "to"))
    f.jump(head)
    f.label(fields)
    f.branch(f.ne(f.rd(nfields), 0), select, done)
    f.label(select)
    f.set("top", f.sub(f.rd(nfields), 1))
    f.wr(nfields, "top")
    f.set("fieldID", read(f, stack, "top"))
    f.set("addr", field(f, f.rd(typ), "nominal"))
    reject(f, f.eq("addr", MISSING), 12, "fieldID")
    check_call(f, "rNominal", "module", "addr", key("record"), "useSite")
    f.set("dest", f.call("rModule", field(f, "addr", "module")))
    f.wr(owner, "dest")
    f.set("d", f.call("rDef", "dest", field(f, "addr", "def")))
    f.set("f", f.call("rFind", field(f, "d", "fields"), "fieldID"))
    reject(f, f.eq("f", MISSING), 23, "fieldID")
    f.wr(typ, field(f, "f", "type"))
    f.jump(head)
    f.label(done)
    f.ret(0)
    yield f.done()

    f = Fn("rProjection", ("module","body","op","args"))
    f.set("first", f.add("args",1))
    f.set("second", next_(f,"first"))
    for op, kind in (("record.field","record"), ("enum.match","enum")):
        with when(f, f.ne(word(f,"op",op),0)):
            f.set("addr",field(f,f.rd(typ),"nominal"))
            reject(f,f.eq("addr",MISSING),12,"first")
            check_call(f,"rNominal","module","addr",key(kind),"first")
            f.set("d",f.call("rDef",f.call("rModule",field(f,"addr","module")),field(f,"addr","def")))
            if op == "record.field":
                reject(f,f.eq(f.call("rFind",field(f,"d","fields"),"second"),MISSING),23,"second")
            else:
                f.set("variants",field(f,"d","variants"))
                reject(f,f.ne(f.call("rLength","second"),f.call("rLength","variants")),24,"second")
                with each(f,"second","case"):
                    reject(f,f.eq(f.call("rContains","variants",field(f,"case","tag")),0),24,"case")
    f.ret(f.call("rResultProjection", "body", "op", "second"))
    yield f.done()

    f = Fn("rResultProjection", ("body","op","second"))
    with when(f,f.ne(word(f,"op","matchResult"),0)):
        with when(f,f.ne(f.rd(form),0)):
            reject(f,f.ne(f.call("rLength","second"),f.add(f.call("rTagCount",f.rd(form)),1)),25,"second")
        with each(f,"second","case"):
            f.set("tag",field(f,"case","tag"))
            with when(f,f.eq(word(f,"tag","Ok"),0)):
                with when(f,f.ne(f.rd(form),0)):
                    reject(f,f.eq(f.call("rErrorTag",f.rd(form),"tag"),0),25,"case")
                f.set("known",0)
                for name in sorted({e for row in forms for e in row["errors"]}):
                    with when(f,f.ne(word(f,"tag",name),0)):
                        f.set("known",1)
                reject(f,f.eq("known",0),27,"case")
    with when(f,f.ne(word(f,"op","result.propagate"),0)):
        f.set("mappings",next_(f,"second"))
        f.set("out",f.call("rForm",field(f,field(f,field(f,"body","contract"),"result"),"result")))
        with when(f,f.ne(f.rd(form),0)):
            reject(f,f.ne(f.call("rLength","mappings"),f.call("rTagCount",f.rd(form))),25,"mappings")
        with each(f,"mappings","mapping"):
            with when(f,f.ne(f.rd(form),0)):
                reject(f,f.eq(f.call("rErrorTag",f.rd(form),field(f,"mapping","from")),0),25,"mapping")
            with when(f,f.ne("out",0)):
                reject(f,f.eq(f.call("rErrorTag","out",field(f,"mapping","to")),0),27,"mapping")
    f.ret(0)
    yield f.done()


def ordering():
    # W0 CJ1 normalize() additionally orders particular sets/registries. Sorted
    # JSON object keys alone do not establish the canonical package preimage.
    f = Fn("rRawOrder", ("x", "y"))
    f.set("a", read(f, START, "x"))
    f.set("b", read(f, START, "y"))
    f.set("endA", read(f, STOP, "x"))
    f.set("endB", read(f, STOP, "y"))
    head, more, finish = f.new("test"), f.new("more"), f.new("finish")
    f.jump(head)
    f.label(head)
    f.branch(f.lt("a", "endA"), more, finish)
    f.label(more)
    return_if(f, f.ge("b", "endB"), 2)
    f.set("left", f.rd("a"))
    f.set("right", f.rd("b"))
    return_if(f, f.lt("left", "right"), 1)
    return_if(f, f.gt("left", "right"), 2)
    f.set("a", f.add("a", 1))
    f.set("b", f.add("b", 1))
    f.jump(head)
    f.label(finish)
    return_if(f, f.lt("b", "endB"), 1)
    f.ret(0)
    yield f.done()

    f = Fn("rSortKind", ("keyToken",))
    for names, classification in [
            (("modules","imports","exports","definitions","blocks","records"), 1),
            (("requires","ensures","ports","effects"), 2), (("regions",), 3), (("identities",), 4),
            (("locks",), 5), (("cases",), 6), (("mappings",), 7), (("fields",), 8), (("parents",), 9)]:
        for name in names:
            return_if(f, f.ne(word(f, "keyToken", name), 0), classification)
    f.ret(0)
    yield f.done()

    f = Fn("rSortValue", ("row", "role"))
    for role, name in [(1,"id"), (4,"module"), (5,"dependency"), (6,"tag"), (7,"from"), (8,"field")]:
        with when(f, f.eq("role", role)):
            return_if(f, f.eq("role", role), field(f, "row", name))
    with when(f, f.eq("role", 3)):
        with when(f, f.eq(read(f, KIND, "row"), 1)):
            return_if(f, f.eq("role", 3), field(f, "row", "formal"))
    f.ret("row")
    yield f.done()

    f = Fn("rOrdered", ("rows", "role"))
    return_if(f, f.eq("role", 0), 0)
    f.set("previous", MISSING)
    f.set("prevValue", MISSING)
    f.set("first", f.add("rows", 1))
    with each(f, "rows", "row"):
        f.set("value", f.call("rSortValue", "row", "role"))
        # Field declaration order is part of the nominal record layout.
        return_if(f, f.eq("value", MISSING), 0)
        with when(f, f.ne("previous", MISSING)):
            f.set("comparison", f.call("rRawOrder", "prevValue", "value"))
            with when(f, f.eq("role", 4)):
                with when(f, f.eq("comparison", 0)):
                    f.set("av", field(f, "previous", "def"))
                    f.set("bv", field(f, "row", "def"))
                    with when(f, f.eq("av", MISSING)):
                        with when(f, f.ne("bv", MISSING)):
                            f.set("comparison", 1)
                    with when(f, f.ne("av", MISSING)):
                        f.set("comparison", 2)
                        with when(f, f.ne("bv", MISSING)):
                            f.set("comparison", f.call("rRawOrder", "av", "bv"))
            with when(f, f.eq("role", 9)):
                reject(f, f.eq(f.call("rRawOrder", "row", "first"), 0), 10, "row")
                with when(f, f.eq("previous", "first")):
                    f.set("comparison", 1)
            reject(f, f.eq("comparison", 0), 10, "row")
            reject(f, f.ne("comparison", 1), 1, "row")
        f.set("previous", "row")
        f.set("prevValue", "value")
    f.ret(0)
    yield f.done()

    f = Fn("rCanonical", ())
    with indices(f, f.rd(COUNT), "i"):
        with when(f, f.eq(read(f, KIND, "i"), 3)):
            f.set("value", f.add("i", 1))
            with when(f, f.eq(read(f, KIND, "value"), 2)):
                f.set("role", f.call("rSortKind", "i"))
                check_call(f, "rOrdered", "value", "role")
    f.ret(0)
    yield f.done()
