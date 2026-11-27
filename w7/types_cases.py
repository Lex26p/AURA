"""Typed CJ1 witnesses for construction, store/load, field/index, call/return and observation."""
from w2.tests import programs as c
from w5.tests.programs import match, u8, u32
from w1.wire import FORMS

def scalar_cases():
    return ["Unit","Bool","U8","U32","enum","record","array","empty-array",*FORMS]

def result_source(name,data_kind):
    f=FORMS[name];payload=f["payload"]
    if data_kind=="error":
        err=f["errors"][-1];return c.n("created","result.err",name,err),err
    val={"Unit":{"unit":True},"U8":u8(87),"U32":u32(219)}[payload]
    return c.n("created","result.ok",name,val),"Ok"

def typed(kind,mode="ok"):
    defs=[];make=[]
    if kind in ("Unit","Bool","U8","U32"):
        t=kind;v={"Unit":{"unit":True},"Bool":{"bool":True},"U8":u8(183),"U32":u32(219)}[kind]
    elif kind=="enum":
        t=c.nom("shade")
        defs.append({"id":"shade","name":"shade","kind":"enum","visibility":"public","variants":["dark","pale"]})
        make=[c.n("created","enum.make",t,"pale")];v=c.v("created")
    elif kind=="record":
        defs=[c.record("inner",[c.param("byte","U8"),c.param("size","U32")])]
        t=c.nom("inner");make=[c.n("created","record.make",t,[c.field("byte",u8(51)),c.field("size",u32(905))])];v=c.v("created")
    elif kind in ("array","empty-array"):
        t={"array":3 if kind=="array" else 0,"element":"U8"}
        make=[c.n("created","array.make",t,[u8(11),u8(52),u8(138)] if kind=="array" else [])];v=c.v("created")
    else:
        t={"result":kind};new,_=result_source(kind,mode);make=[new];v=c.v("created")
    holder=c.nom("holder");arr={"array":1,"element":t}
    defs.extend([c.record("holder",[c.param("pre","U8"),c.param("member",t),c.param("trailer","U8")]),
                 c.linear("echo",[c.param("it",t)],t,[],c.ret(c.p("it")))])
    operations=[*make,c.call("called","echo",v),
        c.n("wrapped","record.make",holder,[c.field("pre",u8(44)),c.field("member",c.v("called")),c.field("trailer",u8(66))]),
        c.n("member","record.field",c.v("wrapped"),"member"),c.n("loaded","ref.load",c.v("member")),
        c.n("sequence","array.make",arr,[c.v("loaded")]),c.n("address","stack.place",arr),
        c.n("store","ref.store",c.v("address"),c.v("sequence"))]
    start=c.block("start",operations,c.n("pick","array.read",c.v("address"),u32(0),c.edge("decode"),c.edge("bad")))
    final=c.bp("decode","arg")
    extra=[];steps=[];success=77
    def ret(v,id_):return c.ret(u8(v),id_)
    if kind=="U8":term=c.ret(final,"value");success=183
    elif kind=="Bool":
        term=c.n("test","condbr",final,c.edge("yes"),c.edge("bad"));extra=[c.block("yes",[],ret(105,"truth"))];success=105
    elif kind=="Unit":
        # Unit has no payload; returning from echo and both shape operations are checked.
        term=ret(71,"unitOk");success=71
    elif kind=="U32":
        steps=[c.n("narrow","u32.convert.exact",final)]
        term=match("narrowed",c.v("narrow"),("Ok","byte"),("OutOfRange","bad"))
        extra=[c.block("byte",[],c.ret(c.bp("byte","v"),"fit"),[c.param("v","U8")])];success=219
    elif kind=="enum":
        term=c.n("which","enum.match",final,[{"tag":"dark","edge":c.edge("bad")},{"tag":"pale","edge":c.edge("pale")}])
        extra=[c.block("pale",[],ret(103,"shadeOK"))];success=103
    elif kind=="record":
        steps=[c.n("field","record.field",final,"byte"),c.n("get","ref.load",c.v("field"))]
        term=c.ret(c.v("get"),"okField");success=51
    elif kind in ("empty-array","array"):
        term=c.n("innerRead","array.read",final,u32(2),c.edge("found"),c.edge("absent"))
        extra=[c.block("found",[],c.ret(c.bp("found","el"),"okInner"),[c.param("el","U8")]),
               c.block("absent",[],ret(67,"innerBounds"))];success=138 if kind=="array" else 67
    else:
        f=FORMS[kind];payload=f["payload"]
        arms=[("Ok","okResult")]+[(e,"err"+str(j)) for j,e in enumerate(f["errors"])]
        term=match("matchStatus",final,*arms)
        extra=[c.block("okResult",[],ret(74,"okVariant"),[c.param("ok",payload)])]
        extra.extend(c.block("err"+str(j),[],ret(110+j,"variant"+str(j))) for j,_ in enumerate(f["errors"]))
        success=74 if mode=="ok" else 109+len(f["errors"])
    blocks=[start,c.block("decode",steps,term,[c.param("arg",t)]),*extra,c.block("bad",[],ret(250,"fail"))]
    pid="w7type"+kind.replace(".","").replace("-","")+mode
    return c.one(pid,[*defs,c.fn("run",[],"U8",blocks)]),success

def ref_examples():
    t=c.nom("postal");d=c.record("postal",[c.param("tag","U8"),c.param("miles","U32")])
    r=c.ref("read","wire",t)
    tag=c.linear("tag",[c.param("p",r)],"U8",
       [c.n("field","record.field",c.p("p"),"tag"),c.n("byte","ref.load",c.v("field"))],c.ret(c.v("byte")),
       regions=["wire"],effects=[c.eff("Read","wire")])
    n=[c.n("data","record.make",t,[c.field("tag",u8(191)),c.field("miles",u32(589000))]),
       c.n("addr","stack.place",t),c.n("set","ref.store",c.v("addr"),c.v("data")),
       c.n("ref","borrow.read",c.v("addr")),c.call("answer","tag",c.v("ref"),regions=[("wire","local")]),
       c.n("release","borrow.end",c.v("ref"))]
    p=c.one("w7refToNominal",[d,tag,c.linear("run",[],"U8",n,c.ret(c.v("answer")),regions=["local"])])
    t2=c.ref("write","local","U8")
    ops=[c.n("byte","stack.place","U8"),c.n("init","ref.store",c.v("byte"),u8(7)),c.n("owner","borrow.write",c.v("byte")),
         c.n("refStorage","stack.place",t2),c.n("save","ref.store",c.v("refStorage"),c.v("owner")),
         c.n("loaded","move",c.v("refStorage")),c.n("change","ref.store",c.v("loaded"),u8(212)),
         c.n("release","borrow.end",c.v("loaded")),c.n("answer","ref.load",c.v("byte"))]
    q=c.one("w7refInFrame",[c.linear("run",[],"U8",ops,c.ret(c.v("answer")),regions=["local"])])
    return {"ref-to-nominal":(p,191,{"family":"memory","type":"Ref.read","semanticForm":"Ref to nominal parameter/call"}),
            "ref-frame-transfer":(q,212,{"family":"memory","type":"Ref.write","semanticForm":"move exclusive handle from a local frame slot"})}

def examples():
    out=ref_examples()
    for kind in scalar_cases():
        modes=("ok","error") if kind in FORMS else ("ok",)
        for mode in modes:
            pkg,rc=typed(kind,mode)
            out["type-"+kind.replace(".","-")+"-"+mode]=(pkg,rc,{"family":"typed-container","type":kind,"mode":mode,
              "features":["construct","identity","call","return","record.field","array.read","stack","serialization","IR","native"]})
    return out


def type_rejections():
    a,b=c.nom("left"),c.nom("other")
    shared=[c.record("left",[c.param("x","U8")]),c.record("other",[c.param("x","U8")])]
    mk=c.n("rec","record.make",b,[c.field("x",u8(3))])
    tests={}
    def put(key,defs,reason="TypeMismatch"):
        if not any(f["id"]=="run" for f in defs):defs=[*defs,c.linear("run",[],"U8",[],c.ret(u8(1)))]
        tests[key]=(c.one("w7badtype"+key.replace("-",""),defs),reason,{"family":"type-boundary","form":key})
    put("nominal-return",[*shared,c.linear("invalid",[],a,[mk],c.ret(c.v("rec")))])
    put("nominal-field",[*shared,c.record("wrapper",[c.param("inner",a)]),c.linear("run",[],"U8",
            [mk,c.n("fault","record.make",c.nom("wrapper"),[c.field("inner",c.v("rec"))])],c.ret(u8(1)))])
    put("nominal-ref-parameter",[*shared,c.linear("expects",[c.param("p",c.ref("read","r",a))],"U8",[],c.ret(u8(1)),regions=["r"]),
           c.linear("run",[],"U8",[mk,c.n("ref","borrow.read",c.v("rec")),c.call("fault","expects",c.v("ref"),
                    regions=[("r","local")])],c.ret(u8(1)),regions=["local"])])
    put("ref-return",[c.linear("bad",[c.param("p",c.ref("read","r"))],c.ref("read","r"),[],c.ret(c.p("p")),regions=["r"])])
    # Records have no region binders in Core0. This source is rejected by W1
    # on the missing region before a borrowed field can reach the W2 layout check.
    put("ref-in-record",[c.record("refBox",[c.param("member",c.ref("read","r"))])],"MissingTarget")
    put("ref-in-array",[c.linear("bad",[c.param("xs",{"array":1,"element":c.ref("write","r")})],"U8",[],c.ret(u8(1)),regions=["r"])])
    put("write-ref-copy",[c.linear("bad",[c.param("p",c.ref("write","r"))],"U8",
                  [c.n("fault","copy",c.p("p"))],c.ret(u8(1)),regions=["r"])])
    put("mixed-width",[c.linear("run",[],"U8",[c.n("bad","u8.mul.checked",u32(2),u8(3))],c.ret(u8(1)))])
    put("bool-number",[c.linear("run",[],"U8",[c.n("bad","u8.eq",{"bool":True},u8(1))],c.ret(u8(1)))])
    put("unit-condition",[c.fn("run",[],"U8",[c.block("entry",[],c.n("bad","condbr",{"unit":True},c.edge("left"),c.edge("right"))),
                                           c.block("left",[],c.ret(u8(1),"l")),c.block("right",[],c.ret(u8(2),"r"))])])
    put("implicit-number",[c.linear("run",[],"U8",[],c.ret(11))],"Schema")
    put("partial-match",[c.fn("run",[],"U8",[c.block("entry",[c.n("res","u8.add.checked",u8(4),u8(5))],
                match("fault",c.v("res"),("Ok","yes"))),c.block("yes",[],c.ret(c.bp("yes","v")),[c.param("v","U8")])])],"IncompleteMatch")
    return tests
