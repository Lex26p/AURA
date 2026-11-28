"""Closed CJ1 shapes for local, synchronous array loans and finite branch trees."""
from frontend import array, fields, name, number, operation, qualified, require, value_type
from generic_frontend import generic_op, interface, parameters, shape, type_expression


MODES = ("read", "mut")
MEMORY_OPS = {
    "array.new", "array.read", "array.write", "slice.borrow", "slice.sub",
    "slice.split", "slice.read", "slice.write", "slice.len", "slice.empty",
    "loan.end", "bound.add", "eq", "escape",
}


def is_slice(raw):
    return isinstance(raw,dict) and "slice" in raw


def signature(raw, generic, extension=None):
    if extension and extension.signature(raw,generic):
        return
    check_type = type_expression if generic else value_type
    if is_slice(raw):
        fields(raw,"slice","region","mode")
        check_type(raw["slice"])
        name(raw["region"])
        require(raw["mode"] in MODES, "expected read or mut slice")
    else:
        check_type(raw)


def bound(raw):
    if isinstance(raw,str):
        name(raw)
    else:
        number(raw)


def block(body, generic, depth=0, extension=None):
    require(depth <= 32, "slice branch nesting exceeds 32")
    fields(body,"ops","ret")
    for op in array(body["ops"]):
        require(isinstance(op,dict) and isinstance(op.get("op"),str),"expected an operation")
        tag = op["op"]
        if extension and extension.operation(op,generic,depth):
            continue
        if tag not in MEMORY_OPS:
            require(generic or (tag!="copy" and "typeArgs" not in op),"operation requires generics/1")
            (generic_op if generic else operation)(op)
            continue
        required = {
            "array.new":("element","values"), "slice.borrow":("source","start","end","mode"),
            "slice.sub":("source","start","end","mode"), "slice.split":("source","mid","left","right"),
            "slice.read":("source","index"), "array.read":("source","index"),
            "slice.write":("source","index","value"), "array.write":("source","index","value"),
            "loan.end":("source",), "slice.len":("source",), "slice.empty":("source",),
            "bound.add":("left","right"), "eq":("left","right"), "escape":("source","target"),
        }[tag]
        checked = tag in ("slice.borrow","slice.sub","slice.split","bound.add")
        indexed = tag in ("slice.read","array.read","slice.write","array.write")
        shape(op, ("op","id",*required), ("onBounds",) if checked or indexed else ())
        name(op["id"])
        for key in ("source","value"):
            if key in op:
                name(op[key])
        for key in ("start","end","mid","index"):
            if key in op:
                bound(op[key])
        if tag == "array.new":
            (type_expression if generic else value_type)(op["element"])
            for v in array(op["values"]):
                number(v)
        if "mode" in op:
            require(op["mode"] in MODES,"expected read or mut slice")
        if tag in ("slice.split","eq","bound.add"):
            check = bound if tag=="bound.add" else name
            check(op["left"])
            check(op["right"])
        if tag == "escape":
            require(op["target"] in ("global","aggregate","async","thread","external"),"unrecognized escape target")
        if "onBounds" in op:
            target = op["onBounds"]
            if checked and isinstance(target, dict):
                block(target,generic,depth+1,extension)
            else:
                number(target)
    term = body["ret"]
    if isinstance(term, str):
        name(term)
    else:
        fields(term,"if","then","else")
        name(term["if"])
        block(term["then"],generic,depth+1,extension)
        block(term["else"],generic,depth+1,extension)


def inspect(model, extension=None):
    fields(model,"format","project","modules")
    name(model["project"]["id"])
    qualified(model["project"]["entry"])
    generic = {"id":"generics","version":1} in model["project"]["requires"]
    for mod in array(model["modules"]):
        shape(mod, ("id","types","functions"), ("imports","interfaces","witnesses") if generic else ("imports",))
        name(mod["id"])
        for mid in array(mod.get("imports",[])):
            name(mid)
        for d in array(mod.get("interfaces",[])):
            fields(d,"id","version")
            name(d["id"])
            number(d["version"])
        for w in array(mod.get("witnesses",[])):
            fields(w,"id","version","interface","type")
            name(w["id"])
            number(w["version"])
            interface(w["interface"])
            type_expression(w["type"])
        for d in array(mod["types"]):
            shape(d,("id","version","variants"),("typeParams",) if generic else ())
            name(d["id"])
            number(d["version"])
            parameters(d)
            for v in array(d["variants"]):
                fields(v,"id","payload")
                name(v["id"])
                signature(v["payload"],generic,extension)
        for fn in array(mod["functions"]):
            options=("typeParams","version") if generic else ()
            if extension and hasattr(extension,"function"):
                options+=getattr(extension,"function_options",("task",))
                extension.function(fn)
            shape(fn,("id","public","params","result","ops","ret"),options)
            name(fn["id"])
            require(type(fn["public"]) is bool,"expected function visibility")
            parameters(fn)
            if "typeParams" in fn:
                require("version" in fn,"generic function requires a version")
            if "version" in fn:
                number(fn["version"])
            for p in array(fn["params"]):
                fields(p,"id","type")
                name(p["id"])
                signature(p["type"],generic,extension)
            signature(fn["result"],generic,extension)
            block({"ops":fn["ops"],"ret":fn["ret"]},generic,extension=extension)
