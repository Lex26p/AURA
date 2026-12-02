"""Source grammar for data-flow/1. Blocks explicitly list every incoming value."""
from frontend import Diagnostic, array, name, number, qualified, require


def shape(value, required=(), optional=()):
    require(isinstance(value,dict) and set(required)<=value.keys()<=set(required)|set(optional),
            "expected fields "+", ".join(required)+" with optional "+", ".join(optional))


def distinct_names(rows):
    ids=[name(row["id"]) for row in rows]
    require(len(ids)==len(set(ids)), "duplicate local declaration")


def value_type(t, depth=0):
    require(depth<=12, "type nesting limit")
    if isinstance(t,str):
        require(t in ("U8","U32","Unit","U64","USize","SizeError","StorageError","PendingRelease"),"invalid scalar type")
    elif isinstance(t,dict) and "param" in t:
        shape(t,("param",)); name(t["param"])
    elif isinstance(t,dict) and "slice" in t:
        shape(t,("slice","mode","region"),("index",))
        require(t.get("index","USize")=="USize","wide range requires USize indices")
        require(t["mode"]=="read","data-flow/1 supports immutable range loans")
        name(t["region"]); value_type(t["slice"],depth+1)
    elif isinstance(t,dict) and "lease" in t:
        shape(t,("lease",)); require(t["lease"]=="mapping","unknown resource provider contract")
    elif isinstance(t,dict) and "vec" in t:
        shape(t,("vec",)); value_type(t["vec"],depth+1)
    elif isinstance(t,dict) and ("record" in t or "sum" in t):
        kind="record" if "record" in t else "sum"
        shape(t,(kind,"version"),("args",)); qualified(t[kind]); number(t["version"])
        for arg in array(t.get("args",[])):
            value_type(arg,depth+1)
    else:
        raise Diagnostic("InvalidFlowType",t)


def parameters(rows):
    for row in array(rows):
        shape(row,("id","type")); name(row["id"]); value_type(row["type"])
    distinct_names(rows)


def generics(row):
    ps=array(row.get("typeParams",[]))
    for p in ps:
        shape(p,("id","kind","requires")); name(p["id"])
        require(p["kind"]=="type","only rank-one type parameters")
        refs=array(p["requires"])
        require(len(refs)<=1 and all(r=={"interface":"traits.Copy","version":1} for r in refs),"unknown type constraint")
    distinct_names(ps)


def destination(edge):
    shape(edge,("block","args")); name(edge["block"])
    for operand in array(edge["args"]):
        if isinstance(operand,str) and operand.startswith("$field."):
            name(operand[7:])
        elif operand not in ("$value","$payload","$error","$pending"):
            name(operand)


OPS={
    "const":(("type","value"),()),"add":(("left","right","overflow"),()),"eq":(("left","right"),()),
    "lt":(("left","right"),()),"record":(("type","fields"),()),"field":(("source","field"),()),
    "construct":(("type","value","variant"),()),"call":(("function","args"),("typeArgs","witnesses")),
    "witness.call":(("witness","args"),()),"range.len":(("source",),()),"input.range":((),()),
    "input.target":((),()),"input.limit":((),()),"output.word":(("value",),()),"copy":(("value",),()),
    "lease.observe":((),()),"lease.new":(("provider","value"),()),"lease.id":(("source",),()),
    "lease.value":(("source",),()),"lease.provider":(("source",),()),"vec.new":(("type","capacity","limit"),()),
    "vec.len":(("source",),()),"vec.borrow":(("source",),()),"loan.end":(("source",),()),
    "move":(("value",),()),"drop":(("value",),()),
    "release.identity":(("source",),()),"release.park":(("source",),()),
    "input.size.range":((),()),"input.size.limit":((),()),"output.wide":(("value",),()),
    "size.widen":(("value","type"),()),
}


def operation(op):
    require(isinstance(op,dict) and isinstance(op.get("op"),str),"expected flow operation")
    kind=op["op"]
    if kind not in OPS:
        raise Diagnostic("UnknownOperation",kind)
    required,optional=OPS[kind]
    shape(op,("id","op",*required),optional); name(op["id"])
    if "type" in op:
        value_type(op["type"])
    if "value" in op:
        if kind=="const":
            require(type(op["value"]) is int and 0<=op["value"]<1<<64,"invalid unsigned literal")
        elif op["value"] is not None or kind!="construct":
            name(op["value"])
    for k in ("left","right","source","field","variant","witness","provider","capacity","limit"):
        if k in op: name(op[k])
    if "overflow" in op:
        require(type(op["overflow"]) is int and 0<=op["overflow"]<1<<64,"invalid overflow literal")
    if "fields" in op:
        require(isinstance(op["fields"],dict),"named field initializers")
        for k,v in op["fields"].items(): name(k); name(v)
    if "function" in op: qualified(op["function"])
    for arg in array(op.get("args",[])): name(arg)
    for t in array(op.get("typeArgs",[])): value_type(t)
    if "witnesses" in op:
        require(isinstance(op["witnesses"],dict),"named operation arguments")
        for k,v in op["witnesses"].items():
            name(k)
            if isinstance(v,str) and "." in v: qualified(v)
            else: name(v)


def terminator(term):
    require(isinstance(term,dict) and isinstance(term.get("op"),str),"expected flow terminator")
    kind=term["op"]
    keys={"return":("value",),"jump":("to",),"branch":("condition","then","else"),
          "match":("source","arms"),"read":("source","index","ok","error"),"unpack":("source","to"),
          "vec.push":("source","value","ok","error"),"vec.take":("source","ok","error"),
          "vec.remove":("source","ok","error"),"size.convert":("source","type","ok","error"),
          "size.add":("left","right","ok","error"),"size.mul":("left","right","ok","error"),
          "lease.create":("provider","value","ok","error"),"vec.create":("type","capacity","limit","ok","error"),
          "drop.checked":("source","ok","error"),"release.retry":("source","ok","error"),
          "vec.remove.checked":("source","ok","empty","error")}
    if kind not in keys: raise Diagnostic("UnknownTerminator",kind)
    shape(term,("op",*keys[kind]))
    if "type" in term: value_type(term["type"])
    for k in ("condition","source","index","left","right","provider","capacity","limit"):
        if k in term: name(term[k])
    if kind=="return" and term["value"] is not None: name(term["value"])
    if kind in ("vec.push","lease.create"): name(term["value"])
    for k in ("to","then","else","ok","error","empty"):
        if k in term: destination(term[k])
    if kind=="match":
        for arm in array(term["arms"]):
            shape(arm,("variant","to")); name(arm["variant"]); destination(arm["to"])


def inspect(model):
    shape(model,("format","project","modules"))
    for mod in array(model["modules"]):
        shape(mod,("id","types","functions"),("imports","interfaces","witnesses"))
        name(mod["id"])
        for dependency in array(mod.get("imports",[])): name(dependency)
        for row in array(mod.get("interfaces",[])):
            shape(row,("id","version")); name(row["id"]); number(row["version"])
        for row in array(mod.get("witnesses",[])):
            shape(row,("id","version","interface","type")); name(row["id"]); number(row["version"])
            require(row["interface"]=={"interface":"traits.Copy","version":1},"unknown Copy witness")
            value_type(row["type"])
        for t in array(mod["types"]):
            require(isinstance(t,dict),"type declaration")
            key="fields" if "fields" in t else "variants"
            shape(t,("id","version",key),("public","typeParams","ownership"))
            name(t["id"]); number(t["version"]); generics(t)
            require(type(t.get("public",True)) is bool and t.get("ownership","value") in ("value","move"),
                    "invalid nominal representation")
            if key=="fields": parameters(t[key])
            else:
                for v in array(t[key]):
                    shape(v,("id","payload")); name(v["id"]); value_type(v["payload"])
                distinct_names(t[key])
            require(bool(t[key]),"empty nominal value type")
        for f in array(mod["functions"]):
            shape(f,("id","public","params","result","effects","blocks"),("typeParams","version","witnessParams"))
            name(f["id"]); number(f.get("version",1)); generics(f); parameters(f["params"]); value_type(f["result"])
            require(type(f["public"]) is bool,"explicit visibility")
            effects=array(f["effects"])
            require(all(isinstance(e,str) and e in ("input","output","allocation") for e in effects)
                    and len(effects)==len(set(effects)),"unknown or repeated effect")
            for w in array(f.get("witnessParams",[])):
                shape(w,("id","params","result")); name(w["id"]); value_type(w["result"])
                for t in array(w["params"]): value_type(t)
            distinct_names(f.get("witnessParams",[]))
            for b in array(f["blocks"]):
                shape(b,("id","params","ops","term")); name(b["id"]); parameters(b["params"])
                for op in array(b["ops"]): operation(op)
                terminator(b["term"])
            distinct_names(f["blocks"])
