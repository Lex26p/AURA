"""Canonical Core0 functions for schema checking and reading a portable project."""
from . import schema_table as rules
from .abi import TYPE_NODES, TYPE_COUNT, READER
from .source import COUNT, END, FAULT, KIND, MISSING, TEXT, TEXTLEN, TEXTSTART, VALUE, Fn, key

EXPECTED = 66_000       # Per-value schema descriptor; one word per tape node.
ON_ERROR = 68_048       # Diagnostic chosen by the parent rule.
READER_FIELDS = (
    "project", "modules", "snapshot", "revision", "revisionID", "project.id", "project.schema",
    "project.cj1", "project.operations", "project.numeric", "project.codecs", "project.profile",
    "project.modules", "project.platform", "project.entry", "revision.root",
)
SCHEMA_ERROR = 8
VERSION_ERROR = 9
PROFILE_ERROR = 26
OP_ERROR = 29
U8_ERROR = 30


def table_words():
    return rules.Rules(key).words


def read(f, base, offset):
    return f.rd(f.add(base, offset))


def store(f, base, offset, v):
    f.wr(f.add(base, offset), v)


def advance(f, name, step=1):
    f.set(name, f.add(name, step))


def guard(f, condition, error):
    ok = f.new("pass")
    f.branch(condition, ok, error)
    f.label(ok)


def select(f, a, cases, default):
    for v, to in cases:
        following = f.new("next")
        f.branch(f.eq(a, v), to, following)
        f.label(following)
    f.jump(default)


def strings():
    # All bytes come from the decoder's validated UTF-8 scalar arena.
    funcs = []
    f = Fn("schemaIdByte", ("byte", "first"), failure=0)
    for lo, hi, yes in [(65,90,"yes"), (97,122,"yes"), (48,57,"tail")]:
        test, following = f.new("test"), f.new("next")
        f.branch(f.ge("byte",lo), test, following)
        f.label(test)
        f.branch(f.le("byte",hi), yes, following)
        f.label(following)
    select(f, "byte", [(45,"tail"), (46,"tail"), (95,"tail")], "no")
    f.label("tail")
    f.branch(f.eq("first", 0), "yes", "no")
    f.label("yes"); f.ret(1)
    f.label("no"); f.ret(0)
    funcs.append(f.done())

    f = Fn("schemaString", ("node", "rule"), failure=0)
    f.set("width", read(f,TEXTLEN,"node"))
    f.set("start", f.add(TEXT, read(f,TEXTSTART,"node")))
    f.set("limit", f.add("start","width"))
    f.set("cursor", "start")
    select(f, read(f,"rule",3), [(1,"identifier"), (2,"hash")], "lengthTest")
    f.label("lengthTest")
    # UTF-8 scalar count equals the number of bytes outside 0x80..0xbf.
    f.set("maxlen", read(f,"rule",2))
    f.branch(f.le("width","maxlen"), "yes", "countInit")
    f.label("countInit")
    f.set("count",0)
    f.label("countLoop")
    f.branch(f.lt("cursor","limit"), "countByte", "finish")
    f.label("countByte")
    f.set("b", f.rd("cursor"))
    f.branch(f.lt("b",128), "scalar", "high")
    f.label("high")
    f.branch(f.ge("b",192), "scalar", "countNext")
    f.label("scalar")
    advance(f,"count")
    f.label("countNext")
    advance(f,"cursor"); f.jump("countLoop")
    f.label("finish")
    f.branch(f.le("count","maxlen"),"yes","no")
    f.label("identifier")
    guard(f,f.ge("width",1),"no"); guard(f,f.le("width",128),"no")
    guard(f,f.eq(f.call("schemaIdByte",f.rd("cursor"),1),1),"no")
    advance(f,"cursor")
    f.label("idLoop")
    f.branch(f.lt("cursor","limit"),"idByte","yes")
    f.label("idByte")
    guard(f,f.eq(f.call("schemaIdByte",f.rd("cursor"),0),1),"no")
    advance(f,"cursor"); f.jump("idLoop")
    f.label("hash")
    guard(f,f.eq("width",71),"no")
    for offset, value in enumerate(b"sha256:"):
        guard(f,f.eq(read(f,"start",offset),value),"no")
    f.set("cursor",f.add("start",7))
    f.label("hexLoop")
    f.branch(f.lt("cursor","limit"),"hexByte","yes")
    f.label("hexByte")
    f.set("b",f.rd("cursor"))
    guard(f,f.ge("b",48),"no")
    f.branch(f.le("b",57),"hexNext","letter")
    f.label("letter")
    guard(f,f.ge("b",97),"no"); guard(f,f.le("b",102),"no")
    f.label("hexNext")
    advance(f,"cursor"); f.jump("hexLoop")
    f.label("yes"); f.ret(1)
    f.label("no"); f.ret(0)
    return funcs + [f.done()]


def object_rule(table):
    # A dry probe selects a disjoint object branch of oneOf by its allowed/required keys.
    f = Fn("schemaObject", ("node","rule","apply"), failure=SCHEMA_ERROR)
    project = table.compile({"$ref":"#/$defs/Project"})
    f.set("row",read(f,"rule",4)); f.set("left",read(f,"rule",5))
    f.set("matched",0)
    f.label("nextField")
    f.branch(f.eq("left",0),"inventory","field")
    f.label("field")
    f.set("name",f.rd("row"))
    f.set("child",f.call("field","node","name"))
    f.branch(f.eq("child",MISSING),"absent","present")
    f.label("absent")
    f.branch(f.eq(read(f,"row",2),1),"bad","advance")
    f.label("present")
    advance(f,"matched")
    f.branch(f.eq("apply",0),"advance","assign")
    f.label("assign")
    store(f,EXPECTED,"child",read(f,"row",1))
    f.branch(f.eq("rule",project),"profile","advance")
    f.label("profile")
    select(f, "name", [(key(k),"version") for k in ("schema","cj1","operations","numeric","codecs")] +
           [(key(k),"target") for k in ("platform","profile","modules")], "advance")
    f.label("version")
    store(f,ON_ERROR,"child",VERSION_ERROR); f.jump("advance")
    f.label("target")
    store(f,ON_ERROR,"child",PROFILE_ERROR)
    f.label("advance")
    advance(f,"row",3); f.set("left",f.sub("left",1)); f.jump("nextField")

    # Count direct properties. All required keys were matched, so equality also excludes extras.
    f.label("inventory")
    f.set("cursor",f.add("node",1))
    f.set("stop",read(f,END,"node"))
    f.label("countFields")
    f.branch(f.lt("cursor","stop"),"nextKey","counted")
    f.label("nextKey")
    guard(f,f.gt("matched",0),"bad")
    f.set("matched",f.sub("matched",1))
    f.set("v",f.add("cursor",1))
    f.branch(f.eq("apply",0),"skip","checkKey")
    f.label("checkKey")
    f.branch(f.eq(read(f,EXPECTED,"v"),MISSING),"unknown","skip")
    f.label("unknown")
    f.wr(FAULT,"cursor"); f.ret(SCHEMA_ERROR)
    f.label("skip")
    f.set("cursor",read(f,END,"v")); f.jump("countFields")
    f.label("counted")
    guard(f,f.eq("matched",0),"bad")
    f.branch(f.eq("apply",0),"ok","variants")
    f.label("variants")
    f.set("remaining",read(f,"rule",7))
    f.branch(f.eq("remaining",0),"ok","op")
    f.label("op")
    f.set("which",f.call("field","node",key("op")))
    f.set("args",f.call("field","node",key("args")))
    guard(f,f.eq(read(f,KIND,"which"),4),"bad")
    store(f,ON_ERROR,f.call("field","node",key("version")),OP_ERROR)
    f.set("variant",read(f,"rule",6))
    f.label("scanOp")
    f.branch(f.eq("remaining",0),"badOp","opTest")
    f.label("badOp")
    f.wr(FAULT,"which"); f.ret(OP_ERROR)
    f.label("opTest")
    f.branch(f.eq(f.call("literal","which",f.rd("variant")),1),"chooseOp","skipOp")
    f.label("skipOp")
    f.set("remaining",f.sub("remaining",1)); advance(f,"variant",2); f.jump("scanOp")
    f.label("chooseOp")
    store(f,EXPECTED,"args",read(f,"variant",1))
    f.label("ok"); f.ret(0)
    f.label("bad"); f.ret(SCHEMA_ERROR)
    return f.done()


def array_rule():
    f = Fn("schemaArray", ("node","rule"), failure=SCHEMA_ERROR)
    f.set("first", f.add("node",1)); f.set("i","first")
    f.set("end",read(f,END,"node")); f.set("n",0)
    f.set("prefix",read(f,"rule",4)); f.set("nPrefix",read(f,"rule",5))
    f.set("unique",read(f,"rule",7)); f.set("item",read(f,"rule",3))
    f.label("nextItem")
    f.branch(f.lt("i","end"),"assign","count")
    f.label("assign")
    f.branch(f.lt("n","nPrefix"),"prefixItem","generic")
    f.label("prefixItem")
    store(f,EXPECTED,"i",read(f,"prefix","n")); f.jump("checkUnique")
    f.label("generic")
    store(f,EXPECTED,"i","item")
    f.label("checkUnique")
    f.branch(f.eq("unique",1),"priorInit","step")
    f.label("priorInit")
    f.set("j","first")
    f.label("prior")
    f.branch(f.lt("j","i"),"same","step")
    f.label("same")
    f.branch(f.eq(f.call("equal","j","i"),1),"duplicate","skip")
    f.label("duplicate")
    f.wr(FAULT,"i"); f.ret(SCHEMA_ERROR)
    f.label("skip")
    f.set("j",read(f,END,"j")); f.jump("prior")
    f.label("step")
    advance(f,"n"); f.set("i",read(f,END,"i")); f.jump("nextItem")
    f.label("count")
    guard(f,f.ge("n",read(f,"rule",1)),"bad")
    guard(f,f.le("n",read(f,"rule",2)),"bad")
    f.ret(0)
    f.label("bad"); f.ret(SCHEMA_ERROR)
    return f.done()


def choose_rule():
    f = Fn("schemaChoose", ("node","rule","kind"), failure=MISSING)
    f.set("variant",read(f,"rule",4))
    f.set("left",read(f,"rule",5))
    f.label("scan")
    f.branch(f.eq("left",0),"bad","candidate")
    f.label("candidate")
    f.set("sub",f.rd("variant"))
    f.set("shape",f.rd("sub"))
    f.branch(f.eq("shape",rules.OBJECT),"obj","str")
    f.label("obj")
    f.branch(f.eq("kind",1),"probe","step")
    f.label("probe")
    f.branch(f.eq(f.call("schemaObject","node","sub",0),0),"ok","step")
    f.label("str")
    f.branch(f.eq("kind",4),"ok","step")
    f.label("step")
    advance(f,"variant"); f.set("left",f.sub("left",1)); f.jump("scan")
    f.label("ok"); f.ret("sub")
    f.label("bad"); f.ret(MISSING)
    return f.done()


def reader():
    f = Fn("readProject")
    for i, path in enumerate(READER_FIELDS):
        parent, _, name = path.rpartition(".")
        obj = f.rd(READER + READER_FIELDS.index(parent)) if parent else 0
        f.set("value", f.call("field",obj,key(name)))
        guard(f, f.ne("value",MISSING), "missing")
        f.wr(READER + i,"value")
    f.ret(0)
    f.label("missing"); f.ret(SCHEMA_ERROR)
    return f.done()


def check_node():
    f = Fn("schemaNode", ("i", "kind", "s"))
    f.set("type",f.rd("s"))
    f.branch(f.eq("type",rules.UNION),"select","shape")
    f.label("select")
    f.set("s",f.call("schemaChoose","i","s","kind"))
    guard(f,f.ne("s",MISSING),"bad")
    f.set("type",f.rd("s"))
    f.label("shape")
    select(f, "type", [(rules.ANY,"any"), (rules.OBJECT,"object"), (rules.ARRAY,"array"),
                       (rules.STRING,"string"), (rules.ENUM,"enum"), (rules.INTEGER,"integer"),
                       (rules.BOOLEAN,"boolean"), (rules.TRUE,"true"), (rules.FALSE,"false")], "bad")
    f.label("any"); f.ret(0)
    for kind, name, target, args in [(1,"object","schemaObject",("i","s",1)),(2,"array","schemaArray",("i","s"))]:
        f.label(name)
        guard(f,f.eq("kind",kind),"bad")
        f.set("result",f.call(target,*args))
        f.branch(f.eq("result",0),"step","propagate")
    f.label("string")
    guard(f,f.eq("kind",4),"bad")
    f.branch(f.eq(f.call("schemaString","i","s"),1),"step","bad")
    f.label("enum")
    guard(f,f.eq("kind",4),"bad")
    f.set("left",read(f,"s",5)); f.set("literal",read(f,"s",4))
    f.label("enumLoop")
    guard(f,f.gt("left",0),"bad")
    f.branch(f.eq(f.call("literal","i",f.rd("literal")),1),"step","other")
    f.label("other")
    advance(f,"literal"); f.set("left",f.sub("left",1)); f.jump("enumLoop")
    f.label("integer")
    guard(f,f.eq("kind",5),"bad"); f.set("x",read(f,VALUE,"i"))
    guard(f,f.ge("x",read(f,"s",1)),"bad")
    f.set("upper",read(f,"s",2))
    f.branch(f.le("x","upper"),"step","outOfRange")
    f.label("outOfRange"); f.branch(f.eq("upper",255),"u8","bad")
    f.label("u8"); f.ret(U8_ERROR)
    f.label("boolean")
    f.branch(f.eq("kind",6),"step","false")
    f.label("true"); f.branch(f.eq("kind",6),"step","bad")
    f.label("false"); f.branch(f.eq("kind",7),"step","bad")
    f.label("step"); f.ret(0)
    f.label("propagate"); f.ret("result")
    f.label("bad"); f.ret(read(f,ON_ERROR,"i"))
    return f.done()


def validate(table):
    f = Fn("schema")
    f.set("total",f.rd(COUNT))
    guard(f,f.ge("total",1),"badCount"); guard(f,f.le("total",2048),"badCount")
    f.set("i",0)
    f.label("clear")
    f.branch(f.lt("i","total"),"clearWord","root")
    f.label("clearWord")
    store(f,EXPECTED,"i",MISSING); store(f,ON_ERROR,"i",SCHEMA_ERROR)
    advance(f,"i"); f.jump("clear")
    f.label("root")
    f.wr(EXPECTED,table.root); f.wr(TYPE_COUNT,0); f.set("i",0)
    f.label("visit")
    f.branch(f.lt("i","total"),"token","finish")
    f.label("token")
    f.wr(FAULT,"i")
    f.set("kind",read(f,KIND,"i"))
    f.branch(f.eq("kind",3),"step","value")
    f.label("value")
    f.set("s",read(f,EXPECTED,"i"))
    guard(f,f.ne("s",MISSING),"bad")
    f.branch(f.eq("s",table.compile({"$ref":"#/$defs/Type"})),"typeOrigin","classify")
    f.label("typeOrigin")
    f.set("types",f.rd(TYPE_COUNT))
    store(f,TYPE_NODES,"types","i"); f.wr(TYPE_COUNT,f.add("types",1))
    f.label("classify")
    f.branch(f.eq(f.rd("s"),rules.ANY),"skip","one")
    f.label("skip")
    f.set("i",read(f,END,"i")); f.jump("visit")
    f.label("one")
    f.set("result",f.call("schemaNode","i","kind","s"))
    f.branch(f.eq("result",0),"step","propagate")
    f.label("step"); advance(f,"i"); f.jump("visit")
    f.label("propagate"); f.ret("result")
    f.label("finish"); f.wr(FAULT,MISSING); f.ret(f.call("readProject"))
    f.label("bad"); f.ret(SCHEMA_ERROR)
    f.label("badCount"); f.ret(4)
    return f.done()


def definitions():
    table = rules.Rules(key)
    return [*strings(), object_rule(table), array_rule(), choose_rule(), reader(), check_node(), validate(table)]
