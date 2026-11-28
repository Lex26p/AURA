"""Original Core0 inputs for W2 acceptance, built through the sealed W0 publisher."""
from pathlib import Path

from w1.wire import cj1


def n(key, op, *args):
    return {"id": key, "op": op, "version": 1, "args": list(args)}


def v(key):
    return {"node": key, "slot": 0}


def p(key):
    return {"param": key}


def param(key, typ):
    return {"id": key, "type": typ}


def bp(block, key):
    return {"block": block, "param": key}


def edge(target, *args):
    return {"target": target, "args": list(args)}


def br(key, target, *args):
    return n(key, "br", edge(target, *args))


def block(key, operations, terminator, params=()):
    return {"id": key, "operations": list(operations), "terminator": terminator, "parameters": list(params)}


def fn(key, params, result, blocks, *, regions=(), effects=()):
    contract = {"regions": list(regions), "parameters": list(params), "result": result,
                "requires": [], "ensures": [], "effects": list(effects)}
    return {"id": key, "name": key, "kind": "function", "visibility": "public",
            "body": {"contract": contract, "entry": blocks[0]["id"], "blocks": blocks}}


def linear(key, params, result, ops, term, **kw):
    return fn(key, params, result, [block("entry", ops, term)], **kw)


def ret(value, key="done"):
    return n(key, "return", value)


def unit(key="done"):
    return n(key, "return.unit")


def mod(key, defs, exports=(), imports=()):
    return {"id": key, "definitions": list(defs), "imports": list(imports),
            "exports": [{"id": "s."+did, "view": "api", "target": did} for did in exports]}


def package(pid, modules, entry="run", owner="app", ports=()):
    project = {"id": pid, "schema": 1, "cj1": 1, "operations": 1, "codecs": 1, "numeric": 1,
               "profile": "Core0", "modules": "Mod/1", "platform": "linux-x64/1",
               "entry": {"module": owner, "def": entry}, "ports": list(ports)}
    return cj1.package(project, modules, change="proof-"+pid)


def one(pid, funcs, ports=()):
    return package(pid, [mod("app", funcs)], ports=ports)


def call(node, callee, *args, regions=(), imported=False):
    return n(node, "call", {"binding" if imported else "local": callee},
             [{"formal": f, "actual": a} for f, a in regions], list(args))


def link(pid, provider, did):
    return {"id": "b."+did, "provider": provider["id"], "view": "api", "slot": "s."+did,
            "expected": {"module": provider["id"], "def": did},
            "interface": cj1.digest("interface", cj1.public_view(provider, "api", pid))}


def ref(mode, region, target="U8"):
    return {"ref": mode, "region": region, "to": target}


def eff(kind, region):
    return {"kind": kind, "region": region}


def nom(key):
    return {"nominal": {"module": "app", "def": key}}


def record(key, fields):
    return {"id": key, "name": key, "kind": "record", "visibility": "public", "fields": fields}


def field(name, value):
    return {"field": name, "value": value}


def branch(kind="both"):
    init = n("slot", "stack.place", "U8")
    left = [n("setA", "ref.store", v("slot"), {"u8": 11})]
    right = [n("setB", "ref.store", v("slot"), {"u8": 22})] if kind == "both" else []
    term = n("split", "condbr", p("flag"), edge("left"), edge("right"))
    blocks = [block("entry", [init], term), block("left", left, br("leaveA", "merge")),
              block("right", right, br("leaveB", "merge")),
              block("merge", [n("read", "ref.load", v("slot"))], ret(v("read")))]
    return one("branchInit", [fn("run", [param("flag", "Bool")], "U8", blocks)])


def ownership(mode="transfer"):
    ops = [n("value", "copy", p("seed")), n("relocated", "move", v("value"))]
    source = v("relocated")
    if mode == "reused":
        ops.append(n("bad", "copy", v("value")))
    elif mode == "double":
        ops.append(n("bad", "move", v("value")))
    if mode in ("branch", "loop"):
        entry = block("entry", ops[:1], br("start", "test"))
        test = block("test", [], n("choose", "condbr", p("flag"), edge("transfer"), edge("exit")))
        dest = "test" if mode == "loop" else "exit"
        blocks = [entry, test, block("transfer", ops[1:], br("next", dest)),
                  block("exit", [], ret(v("value")))]
        return one("movePaths", [fn("run", [param("seed", "U8"), param("flag", "Bool")], "U8", blocks)])
    ops.append(call("delivered", "receive", source))
    receive = linear("receive", [param("input", "U8")], "U8", [], ret(p("input")))
    return one("owners", [linear("run", [param("seed", "U8")], "U8", ops, ret(v("delivered"))), receive])


def loans(mode="nested"):
    ops = [n("cell", "stack.place", "U8"), n("seed", "ref.store", v("cell"), {"u8": 5})]
    op = lambda ident, kind, place: n(ident, kind, v(place))
    cases = {
        "nested": [op("outer","borrow.write","cell"), op("inner","borrow.read","outer"),
                   op("val","ref.load","inner"), op("innerEnd","borrow.end","inner"),
                   op("outerEnd","borrow.end","outer")],
        "readers": [op("a","borrow.read","cell"), op("b","borrow.read","cell"),
                    op("aEnd","borrow.end","a"), op("v2","ref.load","b"),
                    op("bEnd","borrow.end","b"), op("again","borrow.write","cell"),
                    op("againEnd","borrow.end","again")],
        "readWrite": [op("a","borrow.read","cell"), op("b","borrow.write","cell")],
        "doubleWrite": [op("a","borrow.write","cell"), op("b","borrow.write","cell")],
        "parentEnds": [op("outer","borrow.write","cell"), op("inner","borrow.read","outer"),
                       op("bad","borrow.end","outer")],
        "ownerWrite": [op("a","borrow.read","cell"), n("bad","ref.store",v("cell"),{"u8": 8})],
        "moveBorrowed": [op("a","borrow.read","cell"), op("bad","move","cell")],
        "expired": [op("a","borrow.read","cell"), op("end","borrow.end","a"), op("bad","ref.load","a")],
        "unclosed": [op("a","borrow.read","cell")],
    }
    if mode in ("loop", "loopLeak", "multiple", "badExit", "unreachable", "branchLoan"):
        entry = block("entry", ops, br("enter", "test"))
        test = block("test", [], n("check","condbr",p("flag"),edge("body"),edge("exit")))
        body = [op("a","borrow.read","cell")]
        if mode == "loop":
            body.append(op("close","borrow.end","a"))
        if mode in ("loop", "loopLeak"):
            blocks = [entry, test, block("body", body, br("back", "test")), block("exit",[],unit())]
        elif mode == "branchLoan":
            blocks = [entry, test, block("body",body,br("next","join")),block("exit",[],br("other","join")),
                      block("join",[n("bad","ref.store",v("cell"),{"u8":4})],unit())]
        else:
            entry["operations"].append(op("common","borrow.read","cell"))
            blocks = [entry,test,block("body",[op("closeA","borrow.end","common")],unit("outA")),
                      block("exit",[op("closeB","borrow.end","common")] if mode == "multiple" else [],unit("outB"))]
            if mode == "unreachable":
                blocks += [block("dead",[op("late","borrow.end","common")],unit("unused"))]
        fun = fn("run",[param("flag","Bool")],"Unit",blocks)
    else:
        fun = linear("run", [], "Unit", ops+cases[mode], unit())
    return one("loanProof", [fun])


def aggregates(mode="complete"):
    rec = record("sample",[param("count","U32"),param("tag","U8")])
    twin = record("replica",[param("count","U32"),param("tag","U8")])
    outer = record("packet",[param("body",nom("sample"))])
    ops = [n("cell","stack.place",nom("sample")),n("quantity","record.field",v("cell"),"count"),
           n("storeCount","ref.store",v("quantity"),{"u32":91}), n("label","record.field",v("cell"),"tag")]
    if mode != "partial":
        ops.append(n("storeTag","ref.store",v("label"),{"u8":7}))
    ops += [n("assembled","ref.load",v("cell")),
            n("packet","record.make",nom("packet"),[field("body",v("assembled"))]),
            call("sent","consume",v("assembled"))]
    arg = nom("replica") if mode == "nominal" else nom("sample")
    if mode == "field":
        ops[2]["args"][1] = {"bool":True}
    consume = linear("consume",[param("item",arg)],"Unit",[],unit())
    return one("aggregateFields",[rec,twin,outer,consume,linear("run",[],"Unit",ops,unit())])


def arrays(mode="valid"):
    typ = {"array":2,"element":"U8"}
    ops = [n("pair","array.make",typ,[{"u8":4},{"u8":6}]),n("slot","stack.place",typ),
           n("fill","ref.store",v("slot"),v("pair"))]
    if mode == "element":
        ops[0]["args"][1][1] = {"u32":6}
    blocks = [block("entry",ops,n("update","array.write",v("slot"),p("idx"),{"u8":9},edge("read"),edge("missing"))),
              block("read",[],n("lookup","array.read",v("slot"),p("idx"),edge("hit"),edge("missing"))),
              block("hit",[],ret(bp("hit","value"),"found"),[param("value","U8")]),
              block("missing",[],ret({"u8":0},"default"))]
    return one("arrayBounds",[fn("run",[param("idx","U32")],"U8",blocks)])


def chain(mode="ok"):
    pid = "relay"
    touch = linear("touch",[param("cell",ref("write","storage"))],"U8",[
        n("before","ref.load",p("cell")),n("update","ref.store",p("cell"),{"u8":17}),
        n("after","ref.load",p("cell"))],ret(v("after")), regions=["storage"],
        effects=[eff("Read","storage"),eff("Write","storage")])
    provider = mod("sensor",[touch],["touch"])
    relay = linear("relay",[param("arg",ref("write","middle"))],"U8",[
        call("delegate","b.touch",p("arg"),regions=[("storage","middle")],imported=True)],ret(v("delegate")),
        regions=["middle"],effects=[eff("Read","middle"),eff("Write","middle")])
    main = linear("run",[param("arg",ref("write","output"))],"U8",[
        call("request","relay",p("arg"),regions=[("middle","output")])],ret(v("request")),
        regions=["output"],effects=[eff("Read","output"),eff("Write","output")])
    if mode == "missingRead":
        touch["body"]["contract"]["effects"].pop(0)
    elif mode == "missingWrite":
        touch["body"]["contract"]["effects"].pop()
    elif mode == "missingForward":
        main["body"]["contract"]["effects"].pop()
    return package(pid,[mod("app",[main,relay],imports=[link(pid,provider,"touch")]),provider])


def borrowed_call():
    peek = linear("peek",[param("value",ref("read","inbox"))],"U8",[n("read","ref.load",p("value"))],
                  ret(v("read")), regions=["inbox"],effects=[eff("Read","inbox")])
    ops = [n("slot","stack.place","U8"),n("initialize","ref.store",v("slot"),{"u8":42}),
           n("loan","borrow.read",v("slot")),call("peeked","peek",v("loan"),regions=[("inbox","scratch")]),
           n("close","borrow.end",v("loan"))]
    return one("peekLocal",[peek,linear("run",[],"U8",ops,ret(v("peeked")),regions=["scratch"])])


def enumeration():
    typ = nom("state")
    enum = {"id":"state","name":"state","kind":"enum","visibility":"public","variants":["cold","warm"]}
    const = {"id":"setting","name":"setting","kind":"static","visibility":"private","type":typ,
             "initial":{"enum":{"module":"app","def":"state"},"variant":"cold"}}
    ops = [n("setting","static.place",{"module":"app","def":"setting"}),n("base","ref.load",v("setting")),
           n("override","enum.make",typ,"warm")]
    cases = [{"tag":tag,"edge":edge(tag)} for tag in ("cold","warm")]
    blocks = [block("entry",ops,n("dispatch","enum.match",v("base"),cases)),
              block("cold",[],ret({"bool":False},"no")),block("warm",[],ret({"bool":True},"yes"))]
    return one("thermostat",[const,enum,fn("run",[],"Bool",blocks)])


def ports(mode="valid"):
    emit = {"kind":"Emit","port":"stdout"}
    out = "U32.ShortWrite.WriteFailure"
    ops = [n("bytes","array.make",{"array":2,"element":"U8"},[{"u8":65},{"u8":10}]),
           n("reply","port.write",v("bytes")),n("status","result.err","U8.Overflow","Overflow"),
           n("notify","port.emit034",v("status"))]
    fun = linear("run",[],{"result":out},ops,ret(v("reply")),effects=[emit] if mode=="valid" else [])
    return one("twoPorts",[fun],ports=["stdout.bytes/1","stdout034/1"])


def numeric():
    functions = []
    for op in cj1.OPS:
        if not op.startswith(("u8.","u32.")):
            continue
        sig = cj1.OPS[op]
        out = sig["result"] if "." not in sig["result"] else {"result":sig["result"]}
        params = [param("arg"+str(i),t) for i,t in enumerate(sig["inputs"])]
        op_node = n("operation",op,*[p(t["id"]) for t in params])
        functions.append(linear("test."+op,params,out,[op_node],ret(v("operation"))))
    for form in cj1.data("catalog/results.json")["forms"]:
        t = {"result":form["id"]}
        functions.append(linear("echo."+form["id"],[param("item",t)],t,[],ret(p("item"))))
    f = "U8.Overflow"
    ops = [n("step1","u8.mul.checked",p("x"),{"u8":2})]
    cases = [{"tag":"Ok","edge":edge("success")},{"tag":"Overflow","edge":edge("error")}]
    blocks = [block("entry",ops,n("inspect","matchResult",v("step1"),cases)),
              block("error",[n("bad","result.err",f,"Overflow")],ret(v("bad"),"failed")),
              block("success",[n("step2","u8.add.checked",bp("success","partial"),{"u8":1})],
                    n("forward","result.propagate",v("step2"),edge("complete"),[{"from":"Overflow","to":"Overflow"}]),
                    [param("partial","U8")]),
              block("complete",[n("good","result.ok",f,bp("complete","sum"))],ret(v("good"),"ok"),[param("sum","U8")])]
    return one("arithmetic",[fn("run",[param("x","U8")],{"result":f},blocks),*functions])


def growth(size):
    functions = []
    for i in range(size):
        blocks = [block("entry",[],br("enter","part0"))]
        for j in range(size):
            term = br("next"+str(j),"part"+str(j+1)) if j+1<size else ret({"u8":j})
            blocks.append(block("part"+str(j),[],term))
        functions.append(fn("run" if i==0 else "f"+str(i),[],"U8",blocks))
    return one("growth",functions)


EXAMPLES = {"branch": branch, "ownership": ownership, "borrows": loans, "fields": aggregates,
            "bounds": arrays, "relay": chain, "reborrow-call": borrowed_call, "enum": enumeration,
            "numeric": numeric, "ports": ports}


def publish_examples(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for key, build in EXAMPLES.items():
        (directory/(key+".cj1")).write_bytes(cj1.encode(build()))


if __name__ == "__main__":
    publish_examples(Path(__file__).resolve().parents[1]/"examples")

