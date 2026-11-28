"""CJ1 forms introduced by generics/1. Concrete nodes retain the Core1/1 shapes."""
from frontend import array, fields, name, number, operation, qualified, require


def shape(obj, required, optional=()):
    require(isinstance(obj, dict) and set(required) <= obj.keys() <= set(required) | set(optional),
            "expected fields " + ", ".join(required) + "; optional " + ", ".join(optional))


def interface(ref):
    fields(ref, "interface", "version")
    qualified(ref["interface"])
    number(ref["version"])


def type_expression(value):
    if isinstance(value, str):
        name(value)
    elif isinstance(value, dict) and "param" in value:
        fields(value, "param")
        name(value["param"])
    else:
        shape(value, ("sum", "version"), ("args",))
        qualified(value["sum"])
        number(value["version"])
        for arg in array(value.get("args", [])):
            type_expression(arg)


def parameters(decl):
    for p in array(decl.get("typeParams", [])):
        fields(p, "id", "kind", "requires")
        name(p["id"])
        name(p["kind"])
        for ref in array(p["requires"]):
            interface(ref)
    if "typeParams" in decl:
        require(bool(decl["typeParams"]), "typeParams must declare at least one parameter")


def generic_op(op):
    require(isinstance(op, dict), "operation object")
    if op.get("op") == "copy":
        fields(op, "id", "op", "value")
        name(op["id"])
        name(op["value"])
        return
    # Reuse the previous profile's closed node shapes and operands. The type
    # expression visitor above replaces only its concrete type grammar.
    skeleton = dict(op)
    if op.get("op") == "call" and "typeArgs" in op:
        for arg in array(skeleton.pop("typeArgs")):
            type_expression(arg)
    for field in ("type", "result"):
        if field in op:
            type_expression(op[field])
            skeleton[field] = "U8"
    operation(skeleton)


def inspect(model):
    fields(model, "format", "project", "modules")
    name(model["project"]["id"])
    qualified(model["project"]["entry"])
    for mod in array(model["modules"]):
        shape(mod, ("id","types","functions"), ("imports","interfaces","witnesses"))
        name(mod["id"])
        for mid in array(mod.get("imports", [])):
            name(mid)
        for decl in array(mod.get("interfaces", [])):
            fields(decl, "id", "version")
            name(decl["id"])
            number(decl["version"])
        for impl in array(mod.get("witnesses", [])):
            fields(impl, "id", "version", "interface", "type")
            name(impl["id"])
            number(impl["version"])
            interface(impl["interface"])
            type_expression(impl["type"])
        for decl in array(mod["types"]):
            shape(decl, ("id","version","variants"), ("typeParams",))
            name(decl["id"])
            number(decl["version"])
            parameters(decl)
            for v in array(decl["variants"]):
                fields(v, "id", "payload")
                name(v["id"])
                type_expression(v["payload"])
        for decl in array(mod["functions"]):
            shape(decl, ("id","public","params","result","ops","ret"), ("typeParams","version"))
            name(decl["id"])
            require(type(decl["public"]) is bool, "function visibility")
            if "typeParams" in decl:
                require("version" in decl, "generic function requires a version")
            if "version" in decl:
                number(decl["version"])
            parameters(decl)
            for p in array(decl["params"]):
                fields(p,"id","type")
                name(p["id"])
                type_expression(p["type"])
            type_expression(decl["result"])
            name(decl["ret"])
            for op in array(decl["ops"]):
                generic_op(op)
