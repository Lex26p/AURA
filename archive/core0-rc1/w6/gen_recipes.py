"""Bounded typed fragment grammar; each fresh function consumes and returns U8."""
import copy
import random
from w2.tests import programs as c
from w5.tests.programs import u8,u32,match,checked_byte

SEED=0xA0652026
VERSION="AURA.W6.Structural/1"
FORMS=("arithmetic","conditional","loop","array","record","ownership","port","conversion","static")

def leaf(r,kind,name,mid):
    x=c.p("input")
    base=r.randrange(1,200)
    defs=[];effects=[]
    if kind=="arithmetic":
        action=r.choice(["add","mul","sub"])
        arg=r.randint(1,25) if action!="add" else base
        err="Underflow" if action=="sub" else "Overflow"
        ns=[c.n("value","u8."+action+".checked",x,u8(arg))]
        blocks=checked_byte(ns,"value",[err])
        blocks[-1]["terminator"]=c.ret(u8(base),"fallback")
    elif kind=="conditional":
        pred=c.n("relation","u8."+r.choice(["le","ge","lt","ne"]),x,u8(base))
        blocks=[c.block("start",[pred],c.n("fork","condbr",c.v("relation"),c.edge("a"),c.edge("b"))),
                c.block("a",[],c.ret(x,"left")),c.block("b",[],c.ret(u8(r.randrange(256)),"right"))]
    elif kind=="loop":
        step=r.randint(1,6)
        blocks=[c.block("entry",[],c.br("enter","loop",x)),c.block("loop",[
            c.n("test","u8.lt",c.bp("loop","i"),u8(r.randint(17,46)))],
            c.n("choose","condbr",c.v("test"),c.edge("next"),c.edge("done")),[c.param("i","U8")]),
            c.block("next",[c.n("inc","u8.add.checked",c.bp("loop","i"),u8(step))],
                    match("checked",c.v("inc"),("Ok","again"),("Overflow","bad"))),
            c.block("again",[],c.br("back","loop",c.bp("again","v")),[c.param("v","U8")]),
            c.block("done",[],c.ret(c.bp("loop","i"),"result")),c.block("bad",[],c.ret(u8(255),"failed"))]
    elif kind=="array":
        size=r.randint(2,6);idx=r.randrange(size); t={"array":size,"element":"U8"}
        values=[u8(r.randrange(256)) for _ in range(size)]
        ns=[c.n("items","array.make",t,values),c.n("place","stack.place",t),c.n("init","ref.store",c.v("place"),c.v("items"))]
        check=size if r.getrandbits(1) else idx
        blocks=[c.block("start",ns,c.n("update","array.write",c.v("place"),u32(idx),x,c.edge("check"),c.edge("miss"))),
                c.block("check",[],c.n("read","array.read",c.v("place"),u32(check),c.edge("finish"),c.edge("miss"))),
                c.block("finish",[],c.ret(c.bp("finish","v"),"hit"),[c.param("v","U8")]),
                c.block("miss",[],c.ret(u8(base),"fallback"))]
    elif kind=="record":
        decl="Kind"+name;nom={"nominal":{"module":mid,"def":decl}}
        defs=[c.record(decl,[c.param("word","U32"),c.param("byte","U8")])]
        ns=[c.n("rec","record.make",nom,[c.field("word",u32(r.getrandbits(32))),c.field("byte",x)]),
            c.n("field","record.field",c.v("rec"),"byte"),c.n("read","ref.load",c.v("field"))]
        blocks=[c.block("entry",ns,c.ret(c.v("read")))]
    elif kind=="ownership":
        ns=[c.n("a","copy",x),c.n("b","move",c.v("a")),c.n("slot","stack.place","U8"),
            c.n("set","ref.store",c.v("slot"),c.v("b")),c.n("loan","borrow.read",c.v("slot")),
            c.n("value","ref.load",c.v("loan")),c.n("release","borrow.end",c.v("loan"))]
        blocks=[c.block("entry",ns,c.ret(c.v("value")))]
    elif kind=="port":
        effects=[{"kind":"Emit","port":"stdout"}]
        ns=[]
        for i in range(r.randint(1,3)):
            token="m"+str(i);v=x if i==0 else u8(r.randrange(256))
            ns.extend([c.n(token,"result.ok","U8.Overflow",v),c.n("write"+str(i),"port.emit034",c.v(token))])
        blocks=[c.block("entry",ns,c.ret(x))]
    elif kind=="conversion":
        wide=c.n("wide","u8.widen",x);mul=c.n("op","u32.mul.checked",c.v("wide"),u32(r.randint(1,17)))
        blocks=[c.block("entry",[wide,mul],match("test",c.v("op"),("Ok","narrow"),("Overflow","bad"))),
                c.block("narrow",[c.n("low","u32.convert.exact",c.bp("narrow","v"))],
                    match("range",c.v("low"),("Ok","done"),("OutOfRange","bad")),[c.param("v","U32")]),
                c.block("done",[],c.ret(c.bp("done","v"),"pass"),[c.param("v","U8")]),
                c.block("bad",[],c.ret(u8(base),"fallback"))]
    elif kind=="static":
        ident="bias"+name;defs=[{"id":ident,"name":ident,"kind":"static","visibility":"private","type":"U8","initial":u8(base)}]
        ns=[c.n("address","static.place",{"module":mid,"def":ident}),c.n("initial","ref.load",c.v("address")),
            c.n("sum","u8.add.checked",x,c.v("initial"))]
        blocks=checked_byte(ns,"sum",["Overflow"])
    else:raise AssertionError(kind)
    return defs+[c.fn(name,[c.param("input","U8")],"U8",blocks,effects=effects)]

def positive(index, seed=SEED):
    seed=seed+65537*index
    rnd=random.Random(seed); pid="w6g%02d"%index
    forms=rnd.sample(FORMS,rnd.randint(3,6))
    where=["provider","app",*["provider" if rnd.getrandbits(1) else "app" for _ in forms[2:]]]
    providers=[];local=[];pub=[];calls=[];arg=u8(rnd.randrange(256))
    for j,(kind,module) in enumerate(zip(forms,where,strict=True)):
        name="f"+str(j)
        definitions=leaf(rnd,kind,name,module)
        if module=="provider":providers.extend(definitions);pub.append(name)
        else:local.extend(definitions)
        call_id="s"+str(j)
        calls.append(c.call(call_id,("b." if module=="provider" else "")+name,arg,imported=module=="provider"))
        arg=c.v(call_id)
    io="port" in forms
    root=c.linear("run",[],"U8",calls,c.ret(arg),effects=[{"kind":"Emit","port":"stdout"}] if io else [])
    lib=c.mod("provider",providers,pub)
    app=c.mod("app",[root,*local],imports=[c.link(pid,lib,n) for n in pub])
    pkg=c.package(pid,[app,lib],ports=["stdout034/1"] if io else [])
    return pkg,{"seed":seed,"forms":forms,"modulePlacement":where,"initial":calls[0]["args"][2][0]["u8"]}

def negative_models():
    extra=[c.linear("helper"+str(i),[],"U8",[],c.ret(u8(12+i))) for i in range(4)]
    literal=c.linear("run",[],"U8",[],c.ret({"bool":True}))
    wrong=c.one("w6badtypes",[literal,*extra])
    memory=c.linear("run",[],"U8",[c.n("v","copy",u8(29)),c.n("consumed","move",c.v("v"))],c.ret(c.v("v")))
    port=c.linear("run",[],"U8",[c.n("msg","result.ok","U8.Overflow",u8(85)),c.n("hidden","port.emit034",c.v("msg"))],c.ret(u8(4)))
    struct=c.fn("run",[],"U8",[c.block("entry",[],c.br("wander","absent"))])
    return {"type":(wrong,"TypeMismatch"),"memory":(c.one("w6badmove",[memory,*extra]),"UseAfterMove"),
            "effects":(c.one("w6badport",[port,*extra],ports=["stdout034/1"]),"EffectMismatch"),
            "structure":(c.one("w6badcfg",[struct,*extra]),"BadTarget")}

def rebuild(initial,modules):
    p=initial["project"]
    return c.package(p["id"],modules,entry=p["entry"]["def"],owner=p["entry"]["module"],ports=p["ports"])

def metamorphic():
    def fun(k,val):return c.linear(k,[],"U8",[],c.ret(u8(val)))
    private=fun("unused",74);private["visibility"]="private"
    root=c.mod("app",[fun("run",17),private])
    peers=[c.mod("west",[fun("left",1)]),c.mod("east",[fun("right",2)])]
    base=c.package("w6meta",[root,*peers])
    out={"base":(base,17,"entry returns 17")}
    for mode in ("rename","independentModules","declarationOrder","addFunction","unusedPrivate","constant"):
        mods=copy.deepcopy(base["modules"]);app=next(m for m in mods if m["id"]=="app")
        main=next(d for d in app["definitions"] if d["id"]=="run")
        unused=next(d for d in app["definitions"] if d["id"]=="unused")
        if mode=="rename":main["name"]="RenamedDisplay"
        if mode=="independentModules":mods[1:]=reversed(mods[1:])
        if mode=="declarationOrder":app["definitions"].reverse()
        if mode=="addFunction":app["definitions"].append(fun("independent",62))
        if mode=="unusedPrivate":unused["body"]["blocks"][0]["terminator"]["args"][0]=u8(136)
        if mode=="constant":main["body"]["blocks"][0]["terminator"]["args"][0]=u8(31)
        contract="same exit, stderr and complete ordered writes" if mode!="constant" else "exit changes 17 to 31; type U8, stderr and writes unchanged"
        out[mode]=(rebuild(base,mods),31 if mode=="constant" else 17,contract)
    return out

