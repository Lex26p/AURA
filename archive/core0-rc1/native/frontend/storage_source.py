"""AURA selectors for the existing W0 object store and SQLite object envelopes."""
from .source import Fn, END, KIND, COUNT, MISSING, key

from .abi import SELECTED, LOCK_COUNT, LOCK_ROWS


def definitions():
    f = Fn("storePick", ("role",))
    f.branch(f.eq(f.rd(KIND), 1), "count", "shape")
    f.label("count")
    f.set("i", 1)
    f.set("fields", 0)
    f.label("next")
    f.branch(f.lt("i", f.rd(COUNT)), "pair", "choose")
    f.label("pair")
    f.set("fields", f.add("fields",1))
    f.set("i", f.rd(f.add(END, f.add("i",1))))
    f.jump("next")
    f.label("choose")
    for role, name, fields, selections in (
        (0,"head",4,("format","revision","root","generation")),
        (1,"rev",None,("root","project")),
        (2,"snap",None,("project","records")),
        (3,"project",2,("kind","value")),
        (4,"module",3,("kind","value","owner")),
    ):
        skip = f.new("role")
        f.branch(f.eq("role",role),name,skip)
        f.label(name)
        if fields is not None:
            body = f.new("body")
            f.branch(f.eq("fields",fields),body,"shape")
            f.label(body)
        for i, field in enumerate(selections):
            value = f.call("field",0,key(field))
            good = f.new("present")
            f.branch(f.ne(value,MISSING),good,"shape")
            f.label(good)
            f.wr(SELECTED+i,value)
        expected = {"head":"AURA.Store/1","project":"project","module":"module"}.get(name)
        if expected:
            f.branch(f.eq(f.call("literal", f.rd(SELECTED),key(expected)),1),"ok","shape")
        else:
            f.jump("ok")
        f.label(skip)
    f.branch(f.eq("role",5),"selector","shape")
    f.label("selector")
    f.branch(f.ne(f.call("field",0,key("format")),MISSING),"descriptor","package")
    f.label("descriptor"); f.wr(SELECTED,1); f.ret(0)
    f.label("package")
    f.branch(f.eq("fields",5),"keys","manifest")
    f.label("keys")
    for name in ("project","modules","snapshot","revision","revisionID"):
        good = f.new("found")
        f.branch(f.ne(f.call("field",0,key(name)),MISSING),good,"manifest")
        f.label(good)
    f.wr(SELECTED,0); f.ret(0)
    f.label("shape")
    f.branch(f.eq("role",5),"manifest","otherShape")
    f.label("otherShape")
    f.branch(f.eq("role",0),"manifest","objectShape")
    f.label("objectShape"); f.ret(18)
    f.label("manifest"); f.ret(31)
    f.label("ok"); f.ret(0)
    header = f.done()
    f = Fn("storeLocks")
    snap = f.call("field",0,key("snapshot"))
    locks = f.call("field",snap,key("locks"))
    f.branch(f.lt(locks,f.rd(COUNT)),"kind","bad")
    f.label("kind")
    f.branch(f.eq(f.rd(f.add(KIND,locks)),2),"begin","bad")
    f.label("begin")
    f.set("i",f.add(locks,1))
    f.set("end",f.rd(f.add(END,locks)))
    f.set("n",0)
    f.label("test")
    f.branch(f.lt("i","end"),"row","done")
    f.label("row")
    f.branch(f.lt("n",128),"room","limit")
    f.label("room")
    value = f.call("field","i",key("revision"))
    f.branch(f.ne(value,MISSING),"present","bad")
    f.label("present")
    f.wr(f.add(LOCK_ROWS,"n"),value)
    f.set("n",f.add("n",1)); f.set("i",f.rd(f.add(END,"i"))); f.jump("test")
    f.label("done"); f.wr(LOCK_COUNT,"n"); f.ret(0)
    f.label("bad"); f.ret(8)
    f.label("limit"); f.ret(4)
    return [header,f.done()]
