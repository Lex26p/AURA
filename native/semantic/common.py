"""Authoring helpers. Every operation below lowers to an ordinary Core0 function or operation."""
from native.frontend.source import Fn as FrontFn
from . import abi as a

_literals = {}

def key(s):
    if s not in _literals:
        _literals[s] = 2 + len(_literals)
    return _literals[s]


class Fn(FrontFn):
    def __init__(self, name, args=(), *, failure=0):
        super().__init__(name,args,failure=failure)

    def done(self):
        out = super().done()
        typ = out["body"]["contract"]["parameters"][0]["type"]
        typ["to"]["array"] = a.WORDS
        return out


def get(f,obj,name): return f.call("jGet",obj,key(name))
def put(f,obj,name,value): return f.call("jPut",obj,key(name),value)
def size(f,h): return f.call("jLen",h)
def at(f,arr,i): return f.call("jAt",arr,i)
def num(f,h): return f.call("jNum",h)
def cell(f,base,h): return f.rd(f.add(base,h))
def save(f,base,h,v): return f.wr(f.add(base,h),v)
def fail(f,code,node):
    f.wr(a.BLAME,node)
    f.ret(a.ERROR[code] if isinstance(code,str) else code)
