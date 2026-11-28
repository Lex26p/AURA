"""Closed CJ1 forms for allocation/1, layered on the synchronous slices grammar."""
from frontend import array, fields, name, number, require, value_type
from generic_frontend import shape, type_expression
import slice_frontend

VARIANTS = ("Ok","InsufficientCapacity","OutOfMemory","InvalidSize","InvalidAlignment",
            "ProviderRefused","PoolExhausted","ArenaExhausted","StaleResource","WrongProvider",
            "BorrowConflict","Bounds","SizeOverflow","LiveResources","ElementTypeMismatch")
FORMS = {
    "buf.new":(("provider","element","capacity","alignment","onError"),()),
    "buf.free":(("source",),("provider","onError")), "buf.move":(("source",),("onError",)),
    "buf.reserve":(("source","capacity"),()), "buf.push":(("source","value"),()),
    "buf.pop":(("source",),()), "buf.read":(("source","index"),()),
    "buf.write":(("source","index","value"),()), "buf.empty":(("source",),()),
    "buf.len":(("source",),()), "buf.capacity":(("source",),()), "buf.identity":(("source",),()),
    "provider.close":(("source",),("onError",)), "provider.reset":(("source",),()),
    "provider.used":(("source",),("onError",)), "provider.probe":(("source","token"),()),
    "result.is":(("source","variant"),()), "result.value":(("source","onError"),()),
    "result.match":(("source","arms","result"),())
}
ALLOCATION_OPS = frozenset(FORMS) | {"provider.new"}


def is_buffer(raw):
    return isinstance(raw,dict) and "buf" in raw


class Syntax:
    @staticmethod
    def signature(raw,generic):
        if not is_buffer(raw):
            return False
        fields(raw,"buf","mode","region")
        (type_expression if generic else value_type)(raw["buf"])
        name(raw["region"])
        require(raw["mode"] in slice_frontend.MODES,"Buf arguments require read or mut")
        return True

    @staticmethod
    def operation(op,generic,depth):
        tag = op["op"]
        if tag not in ALLOCATION_OPS:
            return False
        if tag=="provider.new":
            kind = op.get("kind")
            require(kind in ("heap","pool","arena"),"unknown provider kind")
            required,optional = {"heap":((),("bytes",)), "arena":(("bytes",),()),
                                 "pool":(("slots","bytes"),())}[kind]
            shape(op,("id","op","kind","onError",*required),optional)
        else:
            required,optional = FORMS[tag]
            shape(op,("id","op",*required),optional)
        for field in ("id","source","provider","token","value"):
            if field in op:
                name(op[field])
        for field in ("index","slots","bytes","capacity","alignment"):
            if field in op:
                slice_frontend.bound(op[field])
        if "element" in op:
            (type_expression if generic else value_type)(op["element"])
        if tag=="result.is":
            require(op["variant"] in VARIANTS,"unknown allocation Result variant")
        if tag=="result.match":
            (type_expression if generic else value_type)(op["result"])
            for arm in array(op["arms"]):
                require(isinstance(arm,dict) and arm.get("yield") in ("payload","const"),"invalid Result arm")
                fields(arm,*("variant","yield","value") if arm["yield"]=="const" else ("variant","yield"))
                require(arm["variant"] in VARIANTS,"unknown allocation Result variant")
                if "value" in arm:
                    number(arm["value"])
        if "onError" in op:
            handler = op["onError"]
            if tag!="result.value" and isinstance(handler,dict):
                slice_frontend.block(handler,generic,depth+1,Syntax)
            else:
                number(handler)
        return True


def inspect(model):
    slice_frontend.inspect(model,extension=Syntax)
