"""CJ1 shapes of the three opt-in concurrency capabilities."""
from allocation_frontend import Syntax as AllocationSyntax
from frontend import Diagnostic, array, fields, name, number, qualified, require
from generic_frontend import shape, type_expression
import slice_frontend


TAGS = ("Ok","RegistrationFailed","Cancelled","TaskError","Full","Closed","Empty",
        "InvalidTask","InvalidGroup","Pending","MutexMisuse","RuntimeViolation",
        "BorrowConflict","WrongType","ResourceLimit","AlreadyTaken")
FORMS = {
    "group.new":("limit","onError"),"group.joinAll":("source",),"group.end":("source",),
    "group.at":("source","index","onError"),"task.spawn":("group","function","arg","onError"),
    "task.is":("source","variant"),"task.status":("source",),"task.error":("source",),
    "task.value":("source","onError"),"task.await":("source",),"task.signal":("source",),
    "task.cancel":("source",),"task.fail":("code",),"async.await":(),
    "mutex.new":("value","onError"),"mutex.lock":("source",),"mutex.unlock":("source",),
    "mutex.read":("source",),"mutex.write":("source","value"),"mutex.end":("source",),
    "channel.new":("element","capacity","onError"),"channel.send":("source","value","onError"),
    "channel.receive":("source","onError"),"channel.close":("source",),"channel.end":("source",)
}


def message_type(t):
    if isinstance(t,dict) and "buf" in t:
        fields(t,"buf")
        type_expression(t["buf"])
    else:
        type_expression(t)


class Syntax(AllocationSyntax):
    @staticmethod
    def function(fn):
        if "task" not in fn:
            return
        t=fn["task"]
        shape(t,("kind","capture","returns","errors"),("element",))
        require(t["kind"] in ("sync","async") and t["returns"] in ("value","capture"),"invalid task exit contract")
        require(t["capture"] in ("value","move","share","mutex","channel"),"invalid capture mode")
        for parameter in array(fn.get("params", [])):
            typ = parameter.get("type") if isinstance(parameter,dict) else None
            if isinstance(typ,str) and (typ in ("Mapping","FileOwner","PendingRelease","AddressToken")
                                         or typ.startswith(("Ref<","Mut<","Raw<"))):
                code = "SyncConstraintViolation" if t["capture"]=="share" else "SendConstraintViolation"
                raise Diagnostic(code,{"type":typ,"task":fn["id"],"capture":t["capture"],
                                       "reason":"region rights are local to their owner context"},"concurrency","frontend")
        codes=array(t["errors"])
        for code in codes:
            number(code)
        require(len(codes)==len(set(codes)),"repeated task error")
        require(("element" in t)==(t["capture"]=="channel"),"channel capture declares its element")
        if "element" in t:
            message_type(t["element"])

    @classmethod
    def operation(cls,op,generic,depth):
        tag=op["op"]
        if tag not in FORMS:
            return super().operation(op,generic,depth)
        req=FORMS[tag]
        shape(op,("op","id",*req),("provider",) if tag=="channel.new" else ())
        for field in ("id","source","group","arg","provider"):
            if field in op:
                name(op[field])
        if "value" in op:
            (name if tag=="channel.send" else slice_frontend.bound)(op["value"])
        if "function" in op:
            qualified(op["function"])
        if "variant" in op:
            require(op["variant"] in TAGS,"unknown task Result variant")
        for field in ("code","index"):
            if field in op:
                number(op[field])
        for field in ("limit","capacity"):
            if field in op:
                slice_frontend.bound(op[field])
        if "element" in op:
            message_type(op["element"])
        if "onError" in op:
            edge=op["onError"]
            if isinstance(edge,dict):
                slice_frontend.block(edge,generic,depth+1,cls)
            else:
                number(edge)
        return True


def inspect(model):
    slice_frontend.inspect(model,extension=Syntax)
