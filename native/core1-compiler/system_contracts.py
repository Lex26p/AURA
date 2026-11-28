"""Resolve machine layouts and the declared process-level ABI before lowering."""
import re

from frontend import Diagnostic
from system_frontend import WIDTH


def reject(code,detail,reason,stage="system"):
    raise Diagnostic(code,{**detail,"reason":reason},stage,"frontend")


def align_up(n,align):
    return (n+align-1)//align*align


def layout_checked(layout):
    sizes={"Unit":0,"U8":1,"U16":2,"U32":4,"U64":8}
    kind=layout["kind"]
    d={"resource":layout["id"]}
    size,alignment=0,1
    ids=set()
    if kind=="struct":
        for f in layout["fields"]:
            width=sizes[f["type"]]
            at=f["offset"]
            if f["id"] in ids or at<size or at%width:
                reject("LayoutMismatch",dict(d,field=f["id"],minimumOffset=align_up(size,width)),
                       "field is repeated, overlaps an earlier member or violates natural alignment")
            ids.add(f["id"])
            size=at+width
            alignment=max(alignment,width)
        declared=layout["align"]
        if (not ids or declared<alignment or declared>4096 or declared & (declared-1)
                or not size<=layout["size"]<=4096 or layout["size"]%declared):
            reject("LayoutMismatch",dict(d,minimumSize=size,minimumAlign=alignment),
                   "record requires a bounded, aligned extent containing every field")
        return
    else:
        width=sizes[layout["repr"]]
        tags=set()
        payload=0
        for v in layout["variants"]:
            if v["id"] in ids or v["tag"] in tags or v["tag"]>=1<<(width*8):
                reject("LayoutMismatch",d,"duplicate or unrepresentable discriminant")
            ids.add(v["id"])
            tags.add(v["tag"])
            payload=max(payload,sizes[v.get("payload","Unit")])
        size,alignment=width,width
        if payload:
            size=align_up(width,payload)+payload
            alignment=max(width,payload)
    size=align_up(size,alignment)
    if not ids or (size,alignment)!=(layout["size"],layout["align"]):
        reject("LayoutMismatch",dict(d,expectedSize=size,expectedAlign=alignment),"declared extent differs from the machine representation")


IRQ = {"abi":"linux-event/1","entry":"masked","preserve":"sysv-callee","exit":"ack"}
ABI = "sysv-amd64/1"
FIXTURES = {
    "aura_ext_mix":(["U32","U32"],"U32",{"ffi"}),
    "aura_ext_load":([{"ptr":"U32","mode":"read"}],"U32",{"ffi","memory"}),
    "aura_ext_pair":([{"layout":"Pair"}],"U32",{"ffi","memory"}),
    "aura_ext_callback":(["U32"],"U32",{"ffi"}),
    "aura_ext_words":([],{"span":"U32","count":2,"mode":"read","lifetime":"static"},{"ffi","memory"})
}


def unique(rows,key):
    out={}
    for row in rows:
        value=row[key]
        if value in out:
            reject("DuplicateSystemDeclaration",{"resource":value},"duplicate machine declaration")
        out[value]=row
    return out


class Contracts:
    def __init__(self,model):
        src=model["project"].get("system",{})
        self.features={r["id"] for r in model["project"]["requires"]}
        self.functions={m["id"]+"."+f["id"]:f for m in model["modules"] for f in m["functions"]}
        self.layouts=unique(src.get("layouts",[]),"id")
        self.imports=unique(src.get("imports",[]),"symbol")
        self.exports=unique(src.get("exports",[]),"symbol")
        self.link=src.get("link",{})
        self.handlers={}
        self.workers=set()
        for layout in self.layouts.values():
            self.require("abi-c",{"resource":layout["id"]})
            layout_checked(layout)
        for symbol,imp in self.imports.items():
            d={"resource":symbol}
            self.require("abi-c",d)
            if imp["abi"]!=ABI or len(imp["params"])>5 or "ffi" not in imp["effects"]:
                reject("AbiSignatureMismatch",d,"only an explicitly contracted SysV scalar result and up to five arguments are supported")
            if isinstance(imp["result"],dict) and "memory" not in imp["effects"]:
                reject("AbiSignatureMismatch",d,"foreign static storage requires an explicit memory effect")
            for t in imp["params"]:
                if isinstance(t,dict):
                    if "memory" not in imp["effects"]:
                        reject("AbiSignatureMismatch",d,"borrowed storage requires a memory effect")
                    if "layout" in t and t["layout"] not in self.layouts:
                        reject("LayoutMismatch",d,"the by-value record layout is unavailable")
            if symbol in FIXTURES:
                args,res,effects=FIXTURES[symbol]
                if imp["params"]!=args or imp["result"]!=res or set(imp["effects"])!=effects:
                    reject("AbiSignatureMismatch",d,"signature differs from the external fixture contract")
            if symbol=="aura_ext_pair":
                pair=self.layouts["Pair"]
                if (pair["size"]!=8 or pair["align"]!=4 or
                    pair.get("fields")!=[{"id":"left","type":"U32","offset":0},{"id":"right","type":"U32","offset":4}]):
                    reject("LayoutMismatch",d,"the fixture takes a pair of U32 fields by value")
        for symbol,exp in self.exports.items():
            d={"resource":symbol}
            self.require("abi-c",d)
            fn=self.functions.get(exp["function"])
            if (exp["abi"]!=ABI or not fn or not fn["public"] or fn.get("typeParams") or
                    any(k in fn for k in ("interrupt","task","unsafe")) or fn["result"] not in ("U8","U32")
                    or any(p["type"] not in ("U8","U32") for p in fn["params"]) or symbol in self.imports):
                reject("AbiSignatureMismatch",d,"export requires an ordinary public scalar SysV function")
            if symbol=="aura_exported_step" and (fn["result"]!="U32" or [p["type"] for p in fn["params"]]!=["U32"]):
                reject("AbiSignatureMismatch",d,"fixture callback requires U32 -> U32")
        if self.link:
            self.require("linker-layout",{"resource":self.link["entry"]})
            if self.link["relocation"]!="pc-relative":
                reject("IncompatibleRelocation",{"resource":self.link["relocation"]},"system objects require checked PC-relative relocations")
            if (self.link["entry"] in self.imports or self.link["entry"] in self.exports or
                    not re.fullmatch(r"\.aura\.[a-zA-Z][a-zA-Z0-9_]{0,39}",self.link["section"]) or
                    self.link["alignment"] not in (1,2,4,8,16,32,64,128,256,512,1024,2048,4096) or
                    self.link["script"]!="aura-layout/1"):
                reject("LinkLayoutMismatch",{"resource":self.link["entry"]},"invalid entry, section, alignment or script contract")
        for qid,fn in sorted(self.functions.items()):
            if "unsafe" in fn and ("task" in fn or "interrupt" in fn):
                reject("UnsafeCallbackContract",{"resource":qid},
                       "the scheduler and interrupt dispatcher cannot acknowledge a caller's unsafe contract")
            if "interrupt" in fn:
                self.require("interrupts",{"resource":qid})
                if (fn["interrupt"]!=IRQ or [p["type"] for p in fn["params"]]!=["U32"] or fn["result"]!="U32"
                        or any(k in fn for k in ("task","typeParams"))):
                    reject("InterruptAbiMismatch",{"resource":qid},"event handlers require the masked, bounded U32 -> U32 host ABI")
                self.handlers[qid]=len(self.handlers)+1
            if "unsafe" in fn:
                self.require("unsafe",{"resource":qid})
        if model["project"]["entry"] in self.handlers or "unsafe" in self.functions.get(model["project"]["entry"],{}):
            reject("InvalidEntry",{"resource":model["project"]["entry"]},"process entry cannot require an interrupt or unsafe caller")
        # System resources in this ABI are process-root scoped. Mark the full
        # call closure so helpers cannot introduce a system effect on a worker.
        from system_frontend import FORMS
        calls={q:set() for q in self.functions}
        system={q for q,fn in self.functions.items() if "unsafe" in fn}
        for q,fn in self.functions.items():
            pending=[{"ops":fn["ops"],"ret":fn["ret"]}]
            while pending:
                b=pending.pop()
                if isinstance(b.get("ret"),dict):
                    pending.extend(b["ret"][k] for k in ("then","else"))
                for op in b["ops"]:
                    if op["op"]=="unsafe":
                        pending.append(op)
                    if op["op"] in FORMS:
                        system.add(q)
                    if op["op"]=="call":
                        calls[q].add(op["function"])
                    pending.extend(op[k] for k in ("onError","onBounds") if isinstance(op.get(k),dict))
        progress=True
        while progress:
            old=len(system)
            system.update(q for q in calls if calls[q]&system)
            progress=len(system)!=old
        for q in sorted(system):
            if "task" in self.functions[q]:
                reject("SystemWorkerConflict",{"resource":q},"process-root resources lack a worker transfer witness")

    def require(self,feature,d):
        if feature not in self.features:
            reject("MissingCapability",dict(d,capability=feature),"missing required system capability")

    def layout_value(self,op,d):
        layout=self.layouts.get(op["layout"])
        d=dict(d,resource=op["layout"])
        if not layout:
            reject("LayoutMismatch",d,"requested layout was not declared")
        query=op["op"].split(".")[1]
        if query in ("align","size"):
            return layout[query]
        if query=="payloadOffset" and layout["kind"]=="sum":
            widths={"Unit":0,"U8":1,"U16":2,"U32":4,"U64":8}
            align=max(1,max(widths[v["payload"]] for v in layout["variants"]))
            return align_up(widths[layout["repr"]],align)
        if query=="offset" and layout["kind"]=="struct":
            for field in layout["fields"]:
                if field["id"]==op["field"]:
                    return field["offset"]
        if query=="tag" and layout["kind"] in ("sum","enum"):
            for variant in layout["variants"]:
                if variant["id"]==op["variant"]:
                    return variant["tag"]
        reject("LayoutMismatch",d,"requested machine layout member is absent")

    def plan(self):
        return dict(layouts=list(self.layouts.values()),imports=list(self.imports.values()),
                    exports=list(self.exports.values()),link=self.link,
                    handlers=[{"function":q,"id":n} for q,n in self.handlers.items()])
