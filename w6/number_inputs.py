"""Test-input producer only. The observer has no dependency on W5's expected outputs."""
import random
from unittest.mock import patch
from .common import BASE, wire

SEED = 37035
OPS = ("u32.add.checked","u32.sub.checked","u32.mul.checked","u32.convert.exact","u8.widen")
CMP = ("eq","ne","lt","le","gt","ge")
MAX = 2**32-1


def cases(seed=SEED):
    rng = random.Random(seed)
    edges = (0,1,254,255,256,65535,65536,2**31-1,2**31,MAX-1,MAX)
    rows = []
    for i in range(16):
        a = rng.getrandbits(32)
        b = rng.choice(edges) if i%2 else rng.getrandbits(32)
        for op in OPS:
            if op=="u8.widen":
                args = [rng.randrange(256)]
            elif op=="u32.convert.exact":
                args = [edges[i%len(edges)] if i%2 else a]
            else:
                args = [a,b]
            rows.append((op,args))
    cmp = [(op, a,b) for a,b in [(0,0),(0,MAX),(2**31,2**31-1),(MAX,MAX),
                                    *((rng.getrandbits(32),rng.getrandbits(32)) for _ in range(8))] for op in CMP]
    return rows, cmp


def produce():
    from w5.tests import numeric as n
    from w1.wire import cj1
    from w2.tests import programs as c
    from w5.driver import build
    rows, cmps = cases()
    def publish(name, pkg):
        p=BASE/"corpus/numeric"/(name+".cj1")
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(cj1.encode(pkg))
        build(p,BASE/"artifacts/numeric"/name/"program",keep_intermediates=True)
    for batch in range(4):
        with patch.object(n,"vectors",return_value=rows[batch*20:batch*20+20]):
            pkg=n.words_project()
        publish("sample"+str(batch),pkg)
    funcs = []
    for op in CMP:
        blocks=[c.block("compare",[c.n("order","u32."+op,c.p("a"),c.p("b"))],
                        c.n("choose","condbr",c.v("order"),c.edge("yes"),c.edge("no"))),
                c.block("yes",[],c.ret(n.u8(1),"one")),c.block("no",[],c.ret(n.u8(0),"zero"))]
        funcs.append(c.fn(op,[c.param("a","U32"),c.param("b","U32")],"U8",blocks))
    funcs.append(n.writer("emitByte",["byte"]))
    body=[]
    for i,(op,a,b) in enumerate(cmps):
        name="value"+str(i)
        body.extend([c.call(name,op,n.u32(a),n.u32(b)),c.call("emit"+str(i),"emitByte",c.v(name))])
    funcs.append(c.linear("main",[],"U8",body,c.ret(n.u8(0)),effects=n.EMIT))
    publish("comparisons",n.hosted("w6comparison",funcs))


if __name__=="__main__":
    produce()

