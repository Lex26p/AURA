"""Independent native checks on a submitted SIR/1 DOM and a previously analyzed W1 input."""
from . import abi
from .common import Fn, at, cell, fail, get, key, put, size
from .sir_source import indices, value_or_null


HASH_PAIRS = 1_750_000


def insist(f, ok, source, code="InvalidSIR"):
    good, bad = f.new("pass"), f.new("reject")
    f.branch(ok, good, bad)
    f.label(bad)
    fail(f, code, source)
    f.label(good)


def same(f, a, b, src, code="InvalidSIR"):
    insist(f,f.ne(f.call("jEqual",a,b),0),src,code)


def shape(f, handle, kind, count, src):
    insist(f,f.eq(f.call("jKind",handle),kind),src)
    insist(f,f.eq(size(f,handle),count),src)


def check(f, proc, *args):
    f.set("status",f.call(proc,*args))
    ok, bad = f.new("checked"), f.new("failure")
    f.branch(f.eq("status",0),ok,bad)
    f.label(bad)
    f.ret("status")
    f.label(ok)


def hash_pair(f, expected, requested):
    f.set("pair",f.call("jArr"))
    f.call("jPush","pair",expected)
    f.call("jPush","pair",requested)
    f.call("jPush",f.rd(HASH_PAIRS),"pair")


def projects():
    f = Fn("svProjects", ("packages","submitted"))
    shape(f,"submitted",abi.ARRAY,size(f,"packages"),"packages")
    with indices(f,size(f,"packages")):
        f.set("src",at(f,"packages","i"))
        f.set("p",at(f,"submitted","i"))
        shape(f,"p",abi.OBJECT,3,"src")
        same(f,get(f,"p","input"),get(f,"src","project"),"src")
        same(f,get(f,"p","revision"),get(f,"src","revisionID"),"src","SnapshotMismatch")
        same(f,get(f,"p","root"),get(f,get(f,"src","revision"),"root"),"src","SnapshotMismatch")
    f.ret(0)
    return f.done()


def identity():
    f = Fn("svIdentity",("source","candidate"))
    shape(f,"candidate",abi.OBJECT,17,"source")
    same(f,get(f,"source","status"),key("StructurallyValid"),"source","SnapshotMismatch")
    for name in ("revision","root","project"):
        same(f,get(f,"candidate",name),get(f,"source",name),"source","SnapshotMismatch")
    same(f,get(f,"candidate","format"),key("AURA.SIR/1"),"source")
    same(f,get(f,"candidate","validationStatus"),key("Accepted"),"source")
    shape(f,get(f,"candidate","diagnostics"),abi.ARRAY,0,"source")
    f.ret(0)
    return f.done()


def selections():
    f = Fn("svSelections",("source","candidate"))
    for dst, src in (("modules","resolvedModules"),("originMap","originMap"),("schemaVersions","schemaVersions"),
                     ("targetProfile","targetProfile"),("languageProfile","languageProfile"),
                     ("importGraph","importGraph"),("exportIndex","exportIndex")):
        same(f,get(f,"candidate",dst),get(f,"source",src),"source","InvalidOrigin" if dst=="originMap" else "InvalidSIR")
    same(f,get(f,"candidate","types"),f.rd(abi.ENV),"source")
    check(f,"svProjects",get(f,"source","packages"),get(f,"candidate","projects"))
    shape(f,get(f,"candidate","functions"),abi.ARRAY,size(f,f.rd(abi.FNS)),"source")
    f.ret(0)
    return f.done()


def header():
    f = Fn("semValidate")
    f.set("source",f.rd(abi.ROOT))
    f.set("candidate",f.rd(abi.CANDIDATE))
    check(f,"svIdentity","source","candidate")
    check(f,"svSelections","source","candidate")
    f.set("body",f.call("jObj"))
    with indices(f,size(f,"candidate")):
        f.set("name",f.call("jKey","candidate","i"))
        copy, skip = f.new("field"),f.new("next")
        f.branch(f.ne(f.call("jEqual","name",key("sirHash")),0),skip,copy)
        f.label(copy)
        f.call("jPut","body","name",f.call("jGet","candidate","name"))
        f.label(skip)
    f.wr(HASH_PAIRS,f.call("jArr"))
    hash_pair(f,get(f,"candidate","sirHash"),f.call("jDigest",key("sir"),"body"))
    f.ret(0)
    return f.done()


def source_revision():
    f = Fn("svRevision",("identity",))
    f.set("origins",get(f,f.rd(abi.ROOT),"originMap"))
    with indices(f,size(f,"origins")):
        f.set("row",at(f,"origins","i"))
        skip = f.new("other")
        for i, name in enumerate(("project","module","definition")):
            matched = f.new("part")
            f.branch(f.ne(f.call("jEqual",at(f,"identity",i),get(f,"row",name)),0),matched,skip)
            f.label(matched)
        f.ret(get(f,"row","revision"))
        f.label(skip)
    f.ret(0)
    return f.done()


def origin():
    f = Fn("svOrigin",("qualified","revision","block","source","origin"))
    insist(f,f.eq(f.call("jKind","origin"),abi.OBJECT),"source","InvalidOrigin")
    insist(f,f.eq(size(f,"origin"),8),"source","InvalidOrigin")
    for i, field in enumerate(("project","module","definition")):
        same(f,get(f,"origin",field),at(f,"qualified",i),"source","InvalidOrigin")
    for field, value in (("revision","revision"),("block",get(f,"block","id")),("node",get(f,"source","id")),
                         ("op",get(f,"source","op")),("version",get(f,"source","version"))):
        same(f,get(f,"origin",field),value,"source","InvalidOrigin")
    f.ret(0)
    return f.done()


def subset():
    f = Fn("svSubset",("actual","source","location"))
    with indices(f,size(f,"source")):
        f.set("field",f.call("jKey","source","i"))
        same(f,f.call("jGet","actual","field"),f.call("jGet","source","field"),"location")
    f.ret(0)
    return f.done()


def node():
    f = Fn("svNode",("defn","revision","block","source","actual","terminator"))
    f.set("typed",cell(f,abi.JUDG,"source"))
    insist(f,f.ne("typed",0),"source","InvalidEvidence")
    shape(f,"actual",abi.OBJECT,f.add(4,f.add(size(f,"source"),size(f,"typed"))),"source")
    check(f,"svOrigin",cell(f,abi.ID,"defn"),"revision","block","source",get(f,"actual","origin"))
    check(f,"svSubset","actual","source","source")
    check(f,"svSubset","actual","typed","source")
    for field, plane in (("effects",abi.LABEL),("halts",abi.HALTS)):
        same(f,get(f,"actual",field),cell(f,plane,"source"),"source")
    same(f,get(f,"actual","memory"),value_or_null(f,cell(f,abi.POINT,"source")),"source")
    f.set("typ",get(f,"actual","type"))
    expect_null, value, done = f.new("term"),f.new("operation"),f.new("finish")
    f.branch(f.eq("terminator",1),expect_null,value)
    f.label(expect_null)
    same(f,"typ",1,"source")
    f.jump(done)
    f.label(value)
    insist(f,f.ne("typ",0),"source")
    insist(f,f.ne(f.call("jKind","typ"),abi.NIL),"source")
    f.label(done)
    f.ret(0)
    return f.done()


def params():
    f = Fn("svParameters",("source","actual"))
    shape(f,"actual",abi.ARRAY,size(f,"source"),"source")
    with indices(f,size(f,"source")):
        f.set("p",at(f,"source","i"))
        f.set("v",at(f,"actual","i"))
        shape(f,"v",abi.OBJECT,2,"p")
        same(f,get(f,"v","id"),get(f,"p","id"),"p")
        same(f,get(f,"v","type"),cell(f,abi.NORMAL,get(f,"p","type")),"p")
    f.ret(0)
    return f.done()


def block():
    f = Fn("svBlock",("defn","revision","source","actual"))
    shape(f,"actual",abi.OBJECT,4,"source")
    same(f,get(f,"actual","id"),get(f,"source","id"),"source")
    check(f,"svParameters",get(f,"source","parameters"),get(f,"actual","parameters"))
    f.set("sourceOps",get(f,"source","operations"))
    f.set("ops",get(f,"actual","operations"))
    shape(f,"ops",abi.ARRAY,size(f,"sourceOps"),"source")
    with indices(f,size(f,"sourceOps")):
        check(f,"svNode","defn","revision","source",at(f,"sourceOps","i"),at(f,"ops","i"),0)
    f.ret(f.call("svNode","defn","revision","source",get(f,"source","terminator"),get(f,"actual","terminator"),1))
    return f.done()


def function():
    f = Fn("svFunction",("defn","actual"))
    shape(f,"actual",abi.OBJECT,8,"defn")
    for dst, plane in (("id",abi.ID),("flow",abi.FLOW),("signature",abi.SIG),
                       ("effects",abi.EFF),("memory",abi.MEM)):
        same(f,get(f,"actual",dst),cell(f,plane,"defn"),"defn")
    f.set("revision",f.call("svRevision",cell(f,abi.ID,"defn")))
    insist(f,f.ne("revision",0),"defn","InvalidOrigin")
    f.set("body",get(f,"defn","body"))
    same(f,get(f,"actual","entry"),get(f,"body","entry"),"defn")
    f.set("stack",get(f,"actual","stack"))
    shape(f,"stack",abi.OBJECT,2,"defn")
    for name, plane in (("localBytes",abi.LOCAL),("pathBytes",abi.PATH)):
        same(f,get(f,"stack",name),f.call("jUint",cell(f,plane,"defn")),"defn")
    f.set("blocks",get(f,"body","blocks"))
    f.set("rows",get(f,"actual","blocks"))
    shape(f,"rows",abi.ARRAY,size(f,"blocks"),"defn")
    with indices(f,size(f,"blocks")):
        check(f,"svBlock","defn","revision",at(f,"blocks","i"),at(f,"rows","i"))
    f.ret(0)
    return f.done()


def functions():
    f = Fn("svFunctions")
    f.set("source",f.rd(abi.FNS))
    f.set("rows",get(f,f.rd(abi.CANDIDATE),"functions"))
    with indices(f,size(f,"source")):
        check(f,"svFunction",at(f,"source","i"),at(f,"rows","i"))
    f.ret(0)
    return f.done()


def seal():
    f = Fn("semCheckSeal")
    f.set("pairs",f.rd(HASH_PAIRS))
    insist(f,f.ne(size(f,"pairs"),0),f.rd(abi.ROOT),"InvalidEvidence")
    with indices(f,size(f,"pairs")):
        f.set("pair",at(f,"pairs","i"))
        same(f,at(f,"pair",0),at(f,"pair",1),f.rd(abi.ROOT))
    f.ret(0)
    return f.done()


def definitions():
    from . import sir_certificates
    return [projects(),identity(),selections(),header(),source_revision(),origin(),subset(),node(),params(),block(),function(),
            functions(),*sir_certificates.definitions(),seal()]
