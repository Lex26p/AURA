"""Core0 construction helpers shared by the CFG and type judgements."""
from contextlib import contextmanager
from .common import Fn, key, get, put, at, size, num, cell, save
from . import abi
from .type_abi import *


def eq(f, x, y):
    return f.eq(f.call("jEqual", x, y), 1)


def neq(f, x, y):
    return f.ne(f.call("jEqual", x, y), 1)


@contextmanager
def when(f, test):
    yes, end = f.new("yes"), f.new("done")
    f.branch(test,yes,end)
    f.label(yes)
    yield
    if f.blocks[-1]["terminator"] is None:
        f.jump(end)
    f.label(end)


def reject(f, test, code, where):
    with when(f,test):
        with when(f,f.eq(f.rd(abi.FAULT),0)):
            f.wr(abi.BLAME,where)
            f.wr(abi.FAULT,abi.ERROR[code])
        f.ret(0)


def require_type(f, expected, actual, where, rule):
    with when(f,neq(f,expected,actual)):
        f.ret(f.call("tMismatch",where,key(rule) if isinstance(rule,str) else rule,expected,actual))


def stop(f):
    with when(f,f.ne(f.rd(abi.FAULT),0)):
        f.ret(0)


@contextmanager
def each(f, arr, elem, *, index=None, start=0):
    idx = index or f.new("index")
    seq = f.new("sequence")
    f.set(seq,arr)
    f.set(idx,start)
    head, item, end = f.new("test"), f.new("row"), f.new("finish")
    f.jump(head); f.label(head)
    f.branch(f.lt(idx,size(f,seq)),item,end)
    f.label(item); f.set(elem,at(f,seq,idx))
    yield
    if f.blocks[-1]["terminator"] is None:
        f.set(idx,f.add(idx,1)); f.jump(head)
    f.label(end)


def obj(f, **fields):
    h = f.call("jObj")
    for name, val in fields.items():
        put(f,h,name,val)
    return h


def push(f, arr, val):
    return f.call("jPush",arr,val)


def vararr(f, name):
    f.set(name,f.call("jArr"))


def out(f, result=None):
    f.ret(result if result is not None else 0)
    return f.done()


def catalog():
    import json
    from pathlib import Path
    base=Path(__file__).resolve().parents[2]/"catalog"
    return (json.loads((base/"operations.json").read_bytes())["operations"],
            json.loads((base/"results.json").read_bytes())["forms"])


def body(f,d):
    return get(f,d,"body")


def ident(f,h):
    return get(f,h,"id")


def declarations(f):
    return f.rd(14)
