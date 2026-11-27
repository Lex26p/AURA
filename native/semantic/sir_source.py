"""Core0 definitions assembling SIR/1 from the pinned source and native analysis facts."""
from contextlib import contextmanager

from . import abi
from .common import Fn, at, cell, get, key, put, size


@contextmanager
def indices(f, length, counter="i"):
    """Publish a counted Core0 loop; the loop runs in the compiled component."""
    stop = counter + "Limit"
    f.set(stop, length)
    f.set(counter, 0)
    test, body, done = f.new("test"), f.new("item"), f.new("done")
    f.label(test)
    f.branch(f.lt(counter,stop),body,done)
    f.label(body)
    yield
    f.set(counter,f.add(counter,1))
    f.jump(test)
    f.label(done)


def value_or_null(f, handle):
    f.set("optionalPoint",handle)
    yes, done = f.new("infeasible"), f.new("point")
    f.branch(f.eq("optionalPoint",0),yes,done)
    f.label(yes)
    f.set("optionalPoint",1)
    f.label(done)
    return f.value("optionalPoint")


def revision():
    f = Fn("sirRevision", ("owner",))
    f.set("packages",get(f,f.rd(abi.ROOT),"packages"))
    with indices(f,size(f,"packages")):
        f.set("p",at(f,"packages","i"))
        candidate = get(f,get(f,"p","project"),"id")
        hit, skip = f.new("found"), f.new("next")
        f.branch(f.eq(f.call("jCmpScalar",candidate,"owner"),0),hit,skip)
        f.label(hit)
        f.ret(get(f,"p","revisionID"))
        f.label(skip)
    f.ret(0)
    return f.done()


def origin():
    f = Fn("sirOrigin", ("qualified","revision","block","node"))
    f.set("out",f.call("jObj"))
    for i, name in enumerate(("project","module","definition")):
        put(f,"out",name,at(f,"qualified",i))
    put(f,"out","revision","revision")
    put(f,"out","block",get(f,"block","id"))
    for dest,src in (("node","id"),("op","op"),("version","version")):
        put(f,"out",dest,get(f,"node",src))
    f.ret("out")
    return f.done()


def node():
    f = Fn("sirNode", ("qualified","revision","block","node"))
    f.set("out",f.call("jCopy","node"))
    f.call("jMerge","out",cell(f,abi.JUDG,"node"))
    for name, plane in (("effects",abi.LABEL),("halts",abi.HALTS)):
        put(f,"out",name,cell(f,plane,"node"))
    put(f,"out","memory",value_or_null(f,cell(f,abi.POINT,"node")))
    put(f,"out","origin",f.call("sirOrigin","qualified","revision","block","node"))
    f.ret("out")
    return f.done()


def parameters():
    f = Fn("sirParameters", ("rows",))
    f.set("out",f.call("jArr"))
    with indices(f,size(f,"rows")):
        f.set("param",at(f,"rows","i"))
        f.set("p",f.call("jCopy","param"))
        put(f,"p","type",cell(f,abi.NORMAL,get(f,"param","type")))
        f.call("jPush","out","p")
    f.ret("out")
    return f.done()


def block():
    f = Fn("sirBlock", ("qualified","revision","block"))
    f.set("out",f.call("jObj"))
    put(f,"out","id",get(f,"block","id"))
    put(f,"out","parameters",f.call("sirParameters",get(f,"block","parameters")))
    f.set("ops",get(f,"block","operations"))
    f.set("rows",f.call("jArr"))
    with indices(f,size(f,"ops")):
        n = at(f,"ops","i")
        f.call("jPush","rows",f.call("sirNode","qualified","revision","block",n))
    put(f,"out","operations","rows")
    term = get(f,"block","terminator")
    put(f,"out","terminator",f.call("sirNode","qualified","revision","block",term))
    f.ret("out")
    return f.done()


def function():
    f = Fn("sirFunction", ("definition",))
    f.set("id",cell(f,abi.ID,"definition"))
    f.set("revision",f.call("sirRevision",at(f,"id",0)))
    f.set("body",get(f,"definition","body"))
    f.set("out",f.call("jObj"))
    put(f,"out","id","id")
    put(f,"out","entry",get(f,"body","entry"))
    for name, plane in (("signature",abi.SIG),("flow",abi.FLOW),("memory",abi.MEM),("effects",abi.EFF)):
        put(f,"out",name,cell(f,plane,"definition"))
    f.set("stack",f.call("jObj"))
    for name, plane in (("localBytes",abi.LOCAL),("pathBytes",abi.PATH)):
        put(f,"stack",name,f.call("jUint",cell(f,plane,"definition")))
    put(f,"out","stack","stack")
    f.set("source",get(f,"body","blocks"))
    f.set("blocks",f.call("jArr"))
    with indices(f,size(f,"source")):
        src = at(f,"source","i")
        f.call("jPush","blocks",f.call("sirBlock","id","revision",src))
    put(f,"out","blocks","blocks")
    f.ret("out")
    return f.done()


def projects():
    f = Fn("sirProjects", ("model",))
    f.set("packages",get(f,"model","packages"))
    f.set("out",f.call("jArr"))
    with indices(f,size(f,"packages")):
        f.set("pkg",at(f,"packages","i"))
        f.set("row",f.call("jObj"))
        put(f,"row","input",get(f,"pkg","project"))
        put(f,"row","revision",get(f,"pkg","revisionID"))
        put(f,"row","root",get(f,get(f,"pkg","revision"),"root"))
        f.call("jPush","out","row")
    f.ret("out")
    return f.done()


INHERITED = ("revision","root","project","originMap","importGraph","exportIndex",
             "languageProfile","schemaVersions","targetProfile")


def build():
    f = Fn("semBuild")
    f.set("model",f.rd(abi.ROOT))
    f.set("sir",f.call("jObj"))
    for field in INHERITED:
        put(f,"sir",field,get(f,"model",field))
    put(f,"sir","modules",get(f,"model","resolvedModules"))
    put(f,"sir","types",f.rd(abi.ENV))
    put(f,"sir","projects",f.call("sirProjects","model"))
    put(f,"sir","format",key("AURA.SIR/1"))
    put(f,"sir","diagnostics",f.call("jArr"))
    put(f,"sir","validationStatus",key("Accepted"))
    f.set("functions",f.call("jArr"))
    f.set("defs",f.rd(abi.FNS))
    with indices(f,size(f,"defs")):
        f.call("jPush","functions",f.call("sirFunction",at(f,"defs","i")))
    put(f,"sir","functions","functions")
    body = f.call("jCopy","sir")
    put(f,"sir","sirHash",f.call("jDigest",key("sir"),body))
    f.wr(abi.OUTPUT,"sir")
    f.ret(0)
    return f.done()


def definitions():
    return [revision(),origin(),node(),parameters(),block(),function(),projects(),build()]
