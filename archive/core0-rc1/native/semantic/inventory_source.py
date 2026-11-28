"""Index the structural rows delivered by W1 for W2's project/module/definition order."""
from .common import Fn,key,get,at,cell,save,fail
from . import abi as a
from .sir_source import indices


def definitions():
    f=Fn("sInventory")
    f.set("declarations",f.call("jArr")); f.set("functions",f.call("jArr"))
    f.wr(a.DECLS,"declarations"); f.wr(a.FNS,"functions")
    f.set("packs",get(f,f.rd(a.ROOT),"packages")); f.set("keys",f.call("jArr"))
    f.set("map",f.call("jObj"))
    with indices(f,f.call("jLen","packs"),"i"):
        f.set("p",at(f,"packs","i")); f.set("pid",get(f,get(f,"p","project"),"id"))
        f.set("mods",get(f,"p","modules"))
        with indices(f,f.call("jLen","mods"),"m"):
            f.set("mod",at(f,"mods","m")); f.set("mid",get(f,"mod","id"))
            f.set("defs",get(f,"mod","definitions"))
            with indices(f,f.call("jLen","defs"),"d"):
                f.set("defn",at(f,"defs","d")); f.set("id",f.call("jArr"))
                for v in ("pid","mid",get(f,"defn","id")):
                    f.call("jPush","id",v)
                save(f,a.ID,"defn","id"); save(f,a.OWNER,"defn","mod")
                f.call("jPush","keys","id")
                # Qualified IDs are unique and source ID spellings cannot contain '/'.
                name=f.call("sQualified","id")
                f.call("jPut","map",name,"defn")
    f.call("jOrder","keys")
    with indices(f,f.call("jLen","keys"),"i"):
        f.set("id",at(f,"keys","i")); f.set("defn",f.call("jGet","map",f.call("sQualified","id")))
        f.call("jPush","declarations","defn")
        append,skip=f.new("function"),f.new("other")
        f.branch(f.eq(get(f,"defn","kind"),key("function")),append,skip)
        f.label(append); f.call("jPush","functions","defn"); f.label(skip)
    f.ret(0)
    inv=f.done()
    f=Fn("sQualified",("id",))
    f.set("s",at(f,"id",0))
    for i in (1,2):
        f.set("s",f.call("jStrCat",f.call("jStrCat","s",key("/")),at(f,"id",i)))
    f.ret("s"); return [f.done(),inv]
