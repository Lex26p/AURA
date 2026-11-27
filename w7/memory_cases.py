"""W7 source fixtures for path-sensitive initialization, lifetime, regions and effects."""
from copy import deepcopy
from w2.tests import programs as c
from w5.tests.programs import u8,u32,match
from w6.gen_recipes import positive

def decl(id_,params,nodes,term,result="U8",**kw):
    return c.linear(id_,params,result,nodes,term,**kw)
def main_ops(nodes,term,**kw):return decl("run",[],nodes,term,**kw)
def op(id_,name,*args):return c.n(id_,name,*args)
def val(id_):return c.v(id_)
def place(id_="cell",t="U8"):return op(id_,"stack.place",t)
def store(id_,p,x):return op(id_,"ref.store",val(p),x)
def read(id_,p):return op(id_,"ref.load",val(p))
def loan(id_,p,mode="read"):return op(id_,"borrow."+mode,val(p))
def end(id_,p):return op(id_,"borrow.end",val(p))
def field(id_,p,k):return op(id_,"record.field",val(p),k)
def marker(id_,value):
    return [op(id_+"ok","result.ok","U8.Overflow",value),op(id_+"write","port.emit034",val(id_+"ok"))]
EMIT=[{"kind":"Emit","port":"stdout"}]
def close_loan(mode):
    nodes=[place(),store("seed","cell",u8(137))]
    if mode=="shared":
        nodes += [loan("a","cell"),loan("b","cell"),read("take","b"),end("ca","a"),end("cb","b")]
    elif mode=="nested-read":
        nodes += [loan("a","cell","write"),loan("b","a","read"),read("take","b"),end("cb","b"),end("ca","a")]
    elif mode=="nested-write":
        nodes += [loan("a","cell","write"),loan("b","a","write"),store("set","b",u8(92)),end("cb","b"),
                  read("take","a"),end("ca","a")]
    elif mode=="auto":
        nodes += [loan("a","cell"),read("take","a")]
    elif mode=="move-place":
        nodes += [op("old","move",val("cell")),store("again","cell",u8(97)),op("take","copy",val("cell"))]
    elif mode=="after-loan":
        nodes += [loan("a","cell"),read("initial","a"),end("closed","a"),op("take","move",val("cell"))]
    elif mode=="multi-exit":
        nodes += [loan("a","cell"),read("v","a"),op("ok","u8.eq",val("v"),u8(137))]
        fn=c.fn("run",[],"U8",[c.block("entry",nodes,op("route","condbr",val("ok"),c.edge("left"),c.edge("right"))),
                 c.block("left",[],c.ret(val("v"),"aExit")),c.block("right",[end("closeB","a")],c.ret(u8(2),"bExit"))])
        return [fn],137
    elif mode=="error-cleanup":
        helper=c.fn("worker",[],{"result":"U8.Overflow"},[
            c.block("entry",[*nodes,loan("l","cell"),op("bad","u8.add.checked",u8(255),u8(2))],
                    op("guard","result.propagate",val("bad"),c.edge("next"),[{"from":"Overflow","to":"Overflow"}])),
            c.block("next",[end("free","l"),op("good","result.ok","U8.Overflow",c.bp("next","x"))],
                    c.ret(val("good")),[c.param("x","U8")])])
        app=c.fn("run",[],"U8",[c.block("entry",[c.call("inv","worker")],match("route",val("inv"),("Ok","v"),("Overflow","err"))),
                c.block("v",[],c.ret(c.bp("v","arg"),"unexpected"),[c.param("arg","U8")]),c.block("err",[],c.ret(u8(81),"expected"))])
        return [helper,app],81
    return [main_ops(nodes,c.ret(val("take")))],{"move-place":97,"nested-write":92}.get(mode,137)

def records(mode):
    typ=c.nom("pair");defs=[c.record("pair",[c.param("small","U8"),c.param("large","U32")])]
    nodes=[place("row",typ),field("small","row","small"),field("large","row","large"),
           store("initLarge","large",u32(10000)),store("initSmall","small",u8(105))]
    if mode=="disjoint":
        nodes += [loan("exclusive","large","write"),loan("smallReader","small"),
                  store("newLarge","exclusive",u32(25000)),read("out","smallReader"),end("first","exclusive"),end("last","smallReader")]
    elif mode=="partial":nodes += [op("all","copy",val("row")),field("part","all","small"),read("out","part")]
    elif mode=="nested":
        defs += [c.record("outer",[c.param("prefix","U8"),c.param("inner",typ)])]
        nodes=[place("outer",c.nom("outer")),field("pairField","outer","inner"),field("small","pairField","small"),
               field("large","pairField","large"),field("prefix","outer","prefix"),store("x","small",u8(105)),
               store("y","large",u32(90500)),store("z","prefix",u8(3)),read("whole","outer"),field("i","whole","inner"),
               field("part","i","small"),read("out","part")]
    return defs+[main_ops(nodes,c.ret(val("out")))],105

def region_pair():
    r=c.ref("write","target");s=c.ref("read","source")
    take=decl("add",[c.param("x",r),c.param("y",s)],[op("from","ref.load",c.p("y")),
            op("before","ref.load",c.p("x")),op("write","ref.store",c.p("x"),val("from")),
            op("after","ref.load",c.p("x"))],c.ret(val("after")),regions=["target","source"],
            effects=[c.eff("Read","source"),c.eff("Read","target"),c.eff("Write","target")])
    r2=c.ref("write","r");s2=c.ref("read","s")
    relay=decl("relay",[c.param("a",r2),c.param("b",s2)],
               [c.call("call","add",c.p("a"),c.p("b"),regions=[("target","r"),("source","s")])],c.ret(val("call")),
               regions=["r","s"],effects=[c.eff("Read","r"),c.eff("Write","r"),c.eff("Read","s")])
    nodes=[place("first"),place("second"),store("prime1","first",u8(5)),store("prime2","second",u8(218)),
           loan("w","first","write"),loan("r","second"),c.call("via","relay",val("w"),val("r"),regions=[("r","localA"),("s","localB")]),
           end("ew","w"),end("er","r"),read("out","first")]
    return [take,relay,main_ops(nodes,c.ret(val("out")),regions=["localA","localB"])],218

def cfg_memory(mode):
    nodes=[place(),store("init","cell",u8(18))] if mode=="loop" else [place()]
    if mode=="loop":
        blocks=[c.block("entry",nodes,c.br("start","head",u8(2))),c.block("head",[
            op("test","u8.gt",c.bp("head","i"),u8(0))],op("fork","condbr",val("test"),c.edge("body"),c.edge("done")),[c.param("i","U8")]),
            c.block("body",[loan("owner","cell","write"),store("update","owner",c.bp("head","i")),end("closed","owner"),
                    op("dec","u8.sub.checked",c.bp("head","i"),u8(1))],match("testResult",val("dec"),("Ok","step"),("Underflow","fail"))),
            c.block("step",[],c.br("again","head",c.bp("step","next")),[c.param("next","U8")]),c.block("done",[read("final","cell")],c.ret(val("final"))),
            c.block("fail",[],c.ret(u8(245),"unexpected"))]
        return [c.fn("run",[],"U8",blocks)],1
    else:
        blocks=[c.block("entry",nodes,op("fork","condbr",c.p("flag"),c.edge("a"),c.edge("b"))),c.block("a",[store("ax","cell",u8(28))],c.br("ac","join")),
                c.block("b",[store("bx","cell",u8(128))],c.br("bc","join")),c.block("join",[read("out","cell")],c.ret(val("out")))]
        f=c.fn("choose",[c.param("flag","Bool")],"U8",blocks)
        nodes=[c.call("a","choose",{"bool":True}),c.call("b","choose",{"bool":False}),*marker("first",val("a")),*marker("second",val("b"))]
        return [f,main_ops(nodes,c.ret(val("b")),effects=EMIT)],128

def positives():
    out={}
    for k in ("shared","nested-read","nested-write","auto","move-place","after-loan","multi-exit","error-cleanup",
              "disjoint","partial","nested","regions","loop","branch"):
        if k in ("disjoint","partial","nested"):defs,rc=records(k)
        elif k=="regions":defs,rc=region_pair()
        elif k in ("loop","branch"):defs,rc=cfg_memory(k)
        else:defs,rc=close_loan(k)
        pkg=c.one("w7case"+k.replace("-",""),defs,ports=["stdout034/1"] if k=="branch" else [])
        out["memory-"+k]=(pkg,rc,{"family":"memory","semanticForm":k})
    for i in range(12):
        pkg,recipe=positive(40+i,seed=0xA087773)
        pid="w7mix"+str(i)
        lib,app=(next(m for m in pkg["modules"] if m["id"]==n) for n in ("provider","app"))
        app["imports"]=[c.link(pid,lib,x["expected"]["def"]) for x in app["imports"]]
        # Interleave local data and the fresh cross-module chain; inserting an actual
        # bounded array lookup would require a CFG edge, so add a load/store pair
        # whose result supplies the first call and is observable in its arguments.
        entry=next(d for d in app["definitions"] if d["id"]=="run")["body"]["blocks"][0]
        call=entry["operations"][0];initial=call["args"][2][0];call["args"][2][0]=val("materialized")
        entry["operations"][:0]=[place("inputCell"),store("inputSeed","inputCell",initial),read("materialized","inputCell")]
        fresh=c.package(pid,[app,lib],ports=pkg["project"]["ports"])
        out["mix-%02d"%i]=(fresh,None,{"family":"composition",**recipe})
    return out

def negatives():
    """Each fault appears on four distinct execution/control-flow paths."""
    ids=["uninit","move-read","double-move","read-write","borrow-dead","parent-early","two-writers",
         "write-read-ref","readers-owner","uninit-borrow","partial-record","transitive-effect","missing-read","missing-write","type-nominal","owner-move-live","loan-double-end","partial-field-read","field-overlap","static-write","direct-emit"]
    out={}
    for k in ids:
        for ctx in ("entry","branch","loop","call"):
            defs=[];ns=[place()]
            if k!="uninit" and k!="uninit-borrow":ns.append(store("seed","cell",u8(18)))
            if k=="uninit":ns.append(read("fault","cell"));code="Uninitialized"
            elif k=="move-read":ns += [op("taken","move",val("cell")),read("fault","cell")];code="UseAfterMove"
            elif k=="double-move":ns += [op("taken","move",val("cell")),op("fault","move",val("cell"))];code="UseAfterMove"
            elif k=="read-write":ns += [loan("r","cell"),loan("fault","cell","write")];code="LoanConflict"
            elif k=="borrow-dead":ns += [loan("r","cell"),end("stop","r"),read("fault","r")];code="DeadLoan"
            elif k=="parent-early":ns += [loan("w","cell","write"),loan("r","w"),end("fault","w")];code="LoanConflict"
            elif k=="two-writers":ns += [loan("w","cell","write"),loan("fault","cell","write")];code="LoanConflict"
            elif k=="write-read-ref":ns += [loan("r","cell"),store("fault","r",u8(38))];code="IllegalWrite"
            elif k=="readers-owner":ns += [loan("r","cell"),loan("r2","cell"),store("fault","cell",u8(39))];code="LoanConflict"
            elif k=="uninit-borrow":ns += [loan("fault","cell")];code="Uninitialized"
            elif k=="partial-record":
                r=c.nom("dual");defs.append(c.record("dual",[c.param("left","U8"),c.param("right","U8")]))
                ns += [place("row",r),field("l","row","left"),store("set","l",u8(47)),op("fault","copy",val("row"))];code="Uninitialized"
            elif k=="owner-move-live":
                ns += [loan("r","cell"),op("fault","move",val("cell"))];code="LoanConflict"
            elif k=="loan-double-end":
                ns += [loan("r","cell"),end("first","r"),end("fault","r")];code="DeadLoan"
            elif k=="partial-field-read":
                r=c.nom("dual");defs.append(c.record("dual",[c.param("left","U8"),c.param("right","U8")]))
                ns += [place("row",r),field("a","row","left"),field("b","row","right"),store("set","a",u8(14)),read("fault","b")];code="Uninitialized"
            elif k=="field-overlap":
                r=c.nom("pair");defs.append(c.record("pair",[c.param("left","U8"),c.param("right","U8")]))
                ns += [place("row",r),field("right","row","right"),store("setR","right",u8(7)),
                       loan("whole","row","write"),read("fault","right")];code="LoanConflict"
            elif k=="static-write":
                defs.append({"id":"origin","name":"origin","kind":"static","visibility":"private","type":"U8","initial":u8(61)})
                ns += [op("addr","static.place",{"module":"app","def":"origin"}),store("fault","addr",u8(99))];code="IllegalWrite"
            elif k=="direct-emit":
                ns+=marker("fault",u8(68));code="EffectMismatch"
            elif k=="transitive-effect":
                defs.append(decl("publisher",[],marker("token",u8(72)),c.ret(u8(32)),effects=EMIT))
                ns+=[c.call("fault","publisher")];code="EffectMismatch"
            elif k in ("missing-read","missing-write"):
                arg=c.p("cell")
                if k=="missing-read":body=[op("fault","ref.load",arg)];result=val("fault");code="MissingRead"
                else:body=[op("fault","ref.store",arg,u8(13))];result=u8(13);code="EffectMismatch"
                foreign=decl("foreign",[c.param("cell",c.ref("write","input"))],body,c.ret(result),regions=["input"],effects=[])
                defs.append(foreign)
                ns += [loan("w","cell","write"),c.call("invoke","foreign",val("w"),regions=[("input","s")]),end("close","w")]
            else:
                a,b=c.nom("left"),c.nom("right");fields=[c.param("x","U8")]
                defs += [c.record("left",fields),c.record("right",fields),decl("only",[c.param("arg",a)],[],c.ret(u8(9)))]
                ns += [op("b","record.make",b,[c.field("x",u8(3))]),c.call("fault","only",val("b"))];code="TypeMismatch"
            kw={"regions":["s"]} if k in ("missing-read","missing-write") else {}
            ender=c.ret(u8(8),"stopHere")
            if ctx=="entry":fn=main_ops(ns,ender,**kw)
            elif ctx=="call":
                # declared local region is bound by a real nested call
                defs.append(decl("sub",[],ns,ender,**kw))
                fn=main_ops([c.call("invokeSub","sub",regions=[("s","s")] if kw else [])],c.ret(val("invokeSub")),**kw)
            elif ctx=="branch":
                fn=c.fn("run",[],"U8",[c.block("entry",[op("which","u8.lt",u8(8),u8(55))],
                    op("branch","condbr",val("which"),c.edge("bad"),c.edge("normal"))),
                    c.block("normal",[],c.ret(u8(44),"otherExit")),c.block("bad",ns,ender)],**kw)
            else:
                # Real backedge and feasible exit; the fault is in the loop body.
                fn=c.fn("run",[],"U8",[c.block("entry",[],c.br("start","head",{"bool":True})),
                    c.block("head",[],op("branch","condbr",c.bp("head","again"),c.edge("body"),c.edge("normal")),[c.param("again","Bool")]),
                    c.block("body",ns,c.br("back","head",{"bool":False})),c.block("normal",[],ender)],**kw)
            label="bad-"+k+"-"+ctx;pkg=c.one("w7"+label.replace("-",""),[*defs,fn],ports=["stdout034/1"] if k in ("transitive-effect","direct-emit") else [])
            out[label]=(pkg,code,{"family":k,"context":ctx})
    return out

