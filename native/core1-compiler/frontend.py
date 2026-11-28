"""Decode the R2 document and resolve its module namespace before semantic admission."""
import re


class Diagnostic(Exception):
    def __init__(self, code, detail, stage="frontend", last_accepted="profile"):
        super().__init__(str(detail))
        self.code = code
        self.detail = detail
        self.stage = stage
        self.last_accepted = last_accepted


def require(valid, detail):
    if not valid:
        raise Diagnostic("InvalidCore1CJ1", detail)


def fields(row, *names):
    require(isinstance(row, dict) and set(row) == set(names), "expected fields " + ", ".join(names))


def array(rows):
    require(isinstance(rows, list), "expected an array")
    return rows


def name(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", value), "invalid identifier")
    return value


def qualified(value):
    require(isinstance(value, str) and value.count(".") == 1, "expected module-qualified identifier")
    for part in value.split("."):
        name(part)
    return value


def number(value):
    require(type(value) is int and 0 <= value <= 0xffffffff, "expected unsigned 32-bit literal")


def value_type(value):
    if isinstance(value, str):
        require(value in ("U8", "U32", "Unit"), "unrecognized scalar type")
        return
    fields(value, "sum", "version")
    qualified(value["sum"])
    number(value["version"])


def operation(op):
    require(isinstance(op,dict) and isinstance(op.get("op"),str), "operation object")
    shape = {"const": ("type","value"), "construct": ("type","variant","value"),
             "call": ("function","arg"), "match": ("type","value","result","arms"),
             "add": ("type","left","right","overflow")}
    kind = op["op"]
    if kind not in shape:
        raise Diagnostic("UnknownOperation",kind)
    fields(op,"id","op",*shape[kind])
    name(op["id"])
    if "type" in op:
        value_type(op["type"])
    if kind == "const":
        number(op["value"])
    elif kind == "construct":
        name(op["variant"])
        if op["value"] is not None:
            name(op["value"])
    elif kind == "call":
        qualified(op["function"])
        if op["arg"] is not None:
            name(op["arg"])
    elif kind == "add":
        name(op["left"])
        name(op["right"])
        number(op["overflow"])
    else:
        name(op["value"])
        value_type(op["result"])
        for arm in array(op["arms"]):
            require(isinstance(arm,dict) and isinstance(arm.get("yield"),str),"match arm")
            action=arm["yield"]
            require(action in ("const","equal","widen","payload"),"unrecognized match arm operation")
            fields(arm,"variant","yield",*(("value",) if action in ("const","equal") else ()))
            name(arm["variant"])
            if "value" in arm:
                number(arm["value"])


def admit(model):
    fields(model,"format","project","modules")
    name(model["project"]["id"])
    entry=qualified(model["project"]["entry"])
    modules=set()
    types,functions=[],[]
    exported={}
    for mod in array(model["modules"]):
        fields(mod,"id","types","functions")
        mid=name(mod["id"])
        require(mid not in modules,"duplicate module "+mid)
        modules.add(mid)
        for decl in array(mod["types"]):
            fields(decl,"id","version","variants")
            tid=mid+"."+name(decl["id"])
            number(decl["version"])
            for variant in array(decl["variants"]):
                fields(variant,"id","payload")
                name(variant["id"])
                value_type(variant["payload"])
            types.append({**decl,"id":tid})
        for f in array(mod["functions"]):
            fields(f,"id","public","params","result","ops","ret")
            fid=mid+"."+name(f["id"])
            require(type(f["public"]) is bool,"function visibility")
            exported[fid]=f["public"]
            value_type(f["result"])
            for p in array(f["params"]):
                fields(p,"id","type")
                name(p["id"])
                value_type(p["type"])
            for op in array(f["ops"]):
                operation(op)
            name(f["ret"])
            functions.append({k:(fid if k=="id" else v) for k,v in f.items() if k!="public"})
    for f in functions:
        home=f["id"].split(".")[0]
        for op in f["ops"]:
            if op["op"] == "call":
                target=op["function"]
                if target.split(".")[0]!=home and exported.get(target) is False:
                    raise Diagnostic("InaccessibleDefinition",target)
    return types, functions, entry, exported
