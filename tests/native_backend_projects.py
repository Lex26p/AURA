"""Three executable W8.7 inputs, including a bounded traversal using two callees."""
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from w2.tests import programs as c
from w7.mod_inputs import chain


def checked(name,typ,operation,literal,failure):
    node=c.n("calc",operation,c.p("x"),{typ.lower():literal})
    match=c.n("choose","matchResult",c.v("calc"),[
        {"tag":"Ok","edge":c.edge("ok")},{"tag":"Overflow","edge":c.edge("overflow")}])
    return c.fn(name,[c.param("x",typ)],typ,[
        c.block("entry",[node],match),
        c.block("ok",[],c.ret(c.bp("ok","value"),"good"),[c.param("value",typ)]),
        c.block("overflow",[],c.ret({typ.lower():failure},"failed"))])


def traversal():
    t={"array":3,"element":"U8"}
    ops=[c.n("data","array.make",t,[{"u8":3},{"u8":7},{"u8":11}]),
         c.n("slot","stack.place",t),c.n("init","ref.store",c.v("slot"),c.v("data"))]
    i=c.bp("loop","index")
    run=c.fn("run",[],"U8",[
        c.block("entry",ops,c.br("begin","loop",{"u32":0},{"u8":0})),
        c.block("loop",[],c.n("lookup","array.read",c.v("slot"),i,c.edge("hit"),c.edge("end")),
                [c.param("index","U32"),c.param("last","U8")]),
        c.block("hit",[c.call("scale","twice",c.bp("hit","value")),c.call("nextIndex","advance",i)],
                c.br("again","loop",c.v("nextIndex"),c.v("scale")),[c.param("value","U8")]),
        c.block("end",[],c.ret(c.bp("loop","last")))])
    return c.one("arrayTraversal",[checked("advance","U32","u32.add.checked",1,0xffffffff),
                                  checked("twice","U8","u8.mul.checked",2,0),run])


def projects(directory):
    directory.mkdir(parents=True,exist_ok=True)
    for name,package in (("chain",chain(3)[1]),("traversal",traversal())):
        (directory/(name+".cj1")).write_bytes(c.cj1.encode(package))
    return {"F-modules":ROOT/"w5/examples/F-modules.cj1","chain":directory/"chain.cj1",
            "traversal":directory/"traversal.cj1"}
