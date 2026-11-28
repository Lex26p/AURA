"""CJ1 surface grammar for opt-in system operations and external contracts."""
from frontend import array, fields, name, number, qualified, require
from generic_frontend import shape
import slice_frontend
from task_frontend import Syntax as TaskSyntax

EFFECTS = ("memory","ffi","syscall","mmio","dma","interrupt","driver","link")
WIDTH = {"U8":1,"U32":4}
SPACES = ("process","physical","device","external")
ACCESS = ("rw","ro","wo","read-clear")
SYSTEM_CAPS = ("unsafe","raw-pointers","abi-c","syscalls-linux-x64","mmio","dma","interrupts","linker-layout")
# Each word names an operand field, independently of its eventual byte width.
FORMS = {
    "mem.local":"bytes alignment", "mem.external":"bytes alignment", "mem.free":"source", "mem.move":"source",
    "ptr.of":"source offset element mode", "ptr.null":"element mode", "ptr.isNull":"source",
    "ptr.add":"source count subtract", "ptr.cast":"source element mode", "ptr.load":"source element",
    "ptr.store":"source element value", "ptr.address":"source", "ptr.from":"source address element mode",
    "addr.space":"source space", "addr.low":"source", "addr.high":"source",
    "ffi.call":"symbol args", "sys.call":"name args", "sys.ok":"source", "sys.errno":"source",
    "sys.status":"source", "sys.value":"source",
    "layout.size":"layout", "layout.align":"layout", "layout.offset":"layout field",
    "layout.tag":"layout variant", "layout.payloadOffset":"layout",
    "driver.claim":"key", "driver.release":"source", "mmio.open":"source bytes width access",
    "mmio.read":"source offset width", "mmio.write":"source offset width value", "mmio.count":"source",
    "mmio.fence":"", "mmio.close":"source", "dma.new":"source bytes alignment", "dma.start":"source",
    "dma.ack":"source ticket", "dma.read":"source offset width", "dma.write":"source offset width value",
    "dma.free":"source", "dma.address":"source", "irq.bind":"source function", "irq.mask":"source masked",
    "irq.deliver":"source value", "irq.end":"source"
}


def effects(raw):
    vals=array(raw)
    require(all(isinstance(x,str) and x in EFFECTS for x in vals),"unknown system effect")
    require(len(set(vals))==len(vals),"duplicate system effect")
    return vals


def abi_type(t):
    if isinstance(t,dict):
        if "ptr" in t:
            fields(t,"ptr","mode")
            require(t["ptr"] in tuple(WIDTH) and t["mode"] in ("read","mut"),"invalid borrowed ABI pointer")
        else:
            fields(t,"layout")
            name(t["layout"])
    else:
        require(t in tuple(WIDTH),"unsupported ABI scalar")


def declaration_shapes(system):
    shape(system,(),("layouts","imports","exports","link"))
    for layout in array(system.get("layouts",[])):
        k=layout.get("kind") if isinstance(layout,dict) else None
        require(k in ("struct","enum","sum"),"unsupported machine layout kind")
        common=("id","kind","align","size")
        fields(layout,*common,*(("fields",) if k=="struct" else ("repr","variants")))
        name(layout["id"])
        for n in ("size","align"): number(layout[n])
        if k=="struct":
            for f in array(layout["fields"]):
                fields(f,"id","type","offset")
                name(f["id"]); number(f["offset"])
                require(f["type"] in ("U8","U16","U32","U64"),"unsupported ABI field representation")
        else:
            require(layout["repr"] in ("U8","U16","U32"),"unsupported discriminator")
            for v in array(layout["variants"]):
                fields(v,"id","tag",*(("payload",) if k=="sum" else ()))
                name(v["id"]); number(v["tag"])
                if k=="sum":
                    require(v["payload"] in ("Unit","U8","U16","U32","U64"),"unsupported machine sum payload")
    for imp in array(system.get("imports",[])):
        fields(imp,"symbol","abi","params","result","effects")
        name(imp["symbol"])
        require(isinstance(imp["abi"],str),"expected an ABI name")
        for t in array(imp["params"]): abi_type(t)
        result=imp["result"]
        if isinstance(result,dict):
            fields(result,"span","count","mode","lifetime")
            require(result["span"] in tuple(WIDTH) and result["mode"]=="read" and
                    result["lifetime"]=="static","expected immutable borrowed static span")
            number(result["count"])
            require(1<=result["count"]<=256,"foreign span extent must be 1..256 elements")
        else:
            require(result in tuple(WIDTH),"invalid ABI result")
        effects(imp["effects"])
    for exp in array(system.get("exports",[])):
        fields(exp,"symbol","abi","function")
        name(exp["symbol"]); qualified(exp["function"])
        require(isinstance(exp["abi"],str),"expected an ABI name")
    if "link" in system:
        l=system["link"]
        fields(l,"entry","section","alignment","relocation","script")
        name(l["entry"]); number(l["alignment"])
        for k in ("section","relocation","script"):
            require(isinstance(l[k],str),"expected linker contract")


class Syntax(TaskSyntax):
    function_options=("task","unsafe","interrupt")

    @staticmethod
    def function(fn):
        TaskSyntax.function(fn)
        if "unsafe" in fn:
            fields(fn["unsafe"],"effects")
            effects(fn["unsafe"]["effects"])
        if "interrupt" in fn:
            fields(fn["interrupt"],"abi","entry","preserve","exit")

    @classmethod
    def operation(cls,op,generic,depth):
        tag=op["op"]
        if tag=="unsafe":
            fields(op,"id","op","effects","ops")
            name(op["id"]); effects(op["effects"])
            slice_frontend.block({"ops":op["ops"],"ret":op["id"]},generic,depth+1,cls)
            return True
        if tag not in FORMS:
            return super().operation(op,generic,depth)
        keys=FORMS[tag].split()
        if tag in ("mem.local","mem.external") and ("element" in op or "initial" in op):
            keys += ["element","initial"]
        fields(op,"op","id",*keys)
        name(op["id"])
        for k in keys:
            v=op[k]
            if k in ("source","ticket","address","name","symbol","layout","field","variant"): name(v)
            elif k in ("bytes","alignment","width","key"): number(v)
            elif k in ("count","offset","value","initial"): slice_frontend.bound(v)
            elif k=="args":
                for x in array(v): slice_frontend.bound(x)
            elif k=="function": qualified(v)
            elif k in ("masked","subtract"): require(type(v) is bool,"expected a Boolean")
            elif k=="mode": require(v in ("read","mut"),"invalid pointer mode")
            elif k=="element": require(v in tuple(WIDTH),"invalid pointer element")
            elif k=="space": require(v in SPACES,"invalid address space")
            elif k=="access": require(v in ACCESS,"invalid register access mode")
        return True


def inspect(model):
    declaration_shapes(model["project"].get("system",{}))
    slice_frontend.inspect(model,extension=Syntax)
