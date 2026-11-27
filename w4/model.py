"""MIR identity, typed machine instructions, static images and symbol requirements."""
from w1.wire import FORMS, HASH
from w3.api import validate as validate_oir
from w3.wire import OperationalResult, MAX_BYTES, Problem, same, snapshot
from .isa import describe, function_symbol, static_symbol

HEADER = ("project", "revision", "root", "sirHash", "oirHash", "targetProfile", "languageProfile",
          "schemaVersions", "projects", "modules")


def source(model, pin, budget):
    if isinstance(model,OperationalResult):
        obj = model.model()
        for k,expected in (("root",model.root),("revision",model.revision),("sirHash",model.sir_hash),("oirHash",model.oir_hash)):
            same(obj.get(k),expected,"W3 public handle and payload","/"+k,"SnapshotMismatch")
        pin = model.oir_hash if pin is None else pin
    elif isinstance(model,dict):
        obj = snapshot(model,budget)
    else:
        raise Problem("InvalidEvidence","previously accepted OIR/1 required","/oirHash")
    verdict = validate_oir(obj,budget=budget)
    d=verdict.get("diagnostic",{})
    if not (verdict["status"]=="Unknown" and d.get("code")=="InvalidEvidence"):
        raise Problem(d.get("code","InvalidOIR"),d.get("rule","invalid structural OIR"),d.get("field"),
                      d.get("expected"),d.get("actual"))
    if pin is None:
        raise Problem("InvalidEvidence","expected hash of accepted W3 artifact required","/oirHash")
    if type(pin) is not str or not HASH.fullmatch(pin):
        raise Problem("SnapshotMismatch","invalid OIRHash selector","/oirHash")
    same(obj["oirHash"],pin,"trusted operational input","/oirHash","SnapshotMismatch")
    same(obj["targetProfile"],"linux-x64/1","target supported by this backend","/targetProfile","UnsupportedProfile")
    return obj


def codecs():
    return {name:{**form,"bytes":4 if form["codec"]=="eax.u8-overflow/1" else 8,"align":4,
                  "returnChannel":"eax" if form["codec"]=="eax.u8-overflow/1" else "hidden-out"}
            for name,form in sorted(FORMS.items())}


def static_images(oir):
    from .layout import layout, field_layout
    declarations={tuple(d["key"]):d for d in oir["types"]}
    def declaration(typ):
        q=typ["nominal"]
        return declarations[q["project"],q["module"],q["def"]]
    def encode(typ,v,buf,pos):
        if isinstance(typ,str):
            if typ!="Unit":
                n=layout(typ,oir)[0]
                buf[pos:pos+n]=int(v[typ.lower()]).to_bytes(n,"little")
        elif "array" in typ:
            stride=layout(typ["element"],oir)[0]
            for i,item in enumerate(v["array"]):
                encode(typ["element"],item,buf,pos+i*stride)
        elif "nominal" in typ:
            row=declaration(typ)
            if row["kind"]=="enum":
                buf[pos:pos+4]=row["variants"].index(v["variant"]).to_bytes(4,"little")
            else:
                for f in v["fields"]:
                    off,ft=field_layout(typ,f["field"],oir)
                    encode(ft,f["value"],buf,pos+off)
        else:
            form=FORMS[typ["result"]]
            if form["codec"]=="eax.u8-overflow/1":
                raw=v["ok"]["u8"] if "ok" in v else form["err"][v["err"]]
                buf[pos:pos+4]=raw.to_bytes(4,"little")
            elif "err" in v:
                buf[pos]=form["err"][v["err"]]
            else:
                encode(form["payload"],v["ok"],buf,pos+4)
    out=[]; allocated=0
    for d in oir["types"]:
        if d["kind"]=="static":
            n,a=layout(d["type"],oir)
            allocated+=max(1,n)
            if allocated*2>MAX_BYTES:
                raise Problem("ResourceLimit","static image exceeds artifact budget","/statics")
            buf=bytearray(n)
            encode(d["type"],d["initial"],buf,0)
            out.append({"id":d["key"],"symbol":static_symbol(d["key"]),"alignment":a,
                        "size":n,"bytes":buf.hex()})
    return out


def point_index(fn):
    return {n["id"]:n for b in fn["blocks"] for n in [*b["operations"],b["terminator"]]}


def origin(fn, block, mid, op_id, node, projects):
    project,module,definition=fn["id"]
    owner=projects[project]
    semantic=node["origin"] if node is not None else {}
    return {"project":project,"revision":owner["revision"],"root":owner["root"],
            "module":module,"definition":definition,"sourceBlock":block.get("sourceBlock"),
            "oirNode":node["id"] if node is not None else None,"sourceNode":semantic.get("node"),
            "sourceOp":semantic.get("op"),"mirNode":mid,"machineOp":op_id,
            "role":"operation" if node is not None else block["role"]}


def machine_function(fn, oir, plan, raw_blocks):
    points=point_index(fn)
    projects={p["input"]["id"]:p for p in oir["projects"]}
    for b in raw_blocks:
        instructions=[]
        for ordinal,raw in enumerate(b["instructions"]):
            ref=raw["origin"]
            meta=describe(raw["mnemonic"],raw["operands"])
            mid=b["id"]+"."+str(ordinal)
            node=points[ref] if ref is not None else None
            instructions.append({"id":mid,"mnemonic":raw["mnemonic"],"operands":raw["operands"],**meta,
                                 "dependencyRef":ref,"origin":origin(fn,b,mid,meta["opID"],node,projects)})
        b["instructions"]=instructions
    return {"id":fn["id"],"symbol":function_symbol(fn["id"]),"signature":fn["signature"],
            "plan":plan,"effects":fn["effects"],"blocks":raw_blocks,
            "dependencyMap":{k:{"opcode":n["opcode"],"dependencies":n["dependencies"],
                                "accesses":n["accesses"],"effects":n["effects"],"errors":n["errors"],
                                "halts":n["halts"],"origin":n["origin"]} for k,n in points.items()}}


def symbol_tables(functions, statics):
    symbols={f["symbol"]:{"section":".text","binding":"global","source":f["id"]} for f in functions}
    symbols.update({d["symbol"]:{"section":".rodata","binding":"hidden-global","source":d["id"]} for d in statics})
    refs=[]
    for f in functions:
        for block in f["blocks"]:
            for inst in block["instructions"]:
                for op in inst["operandTypes"]:
                    target=op.get("symbol") if op["kind"]=="mem" else (
                        op["name"] if op["kind"]=="symbol" and inst["mnemonic"]=="call" else None)
                    if target:
                        if target not in symbols:
                            raise Problem("InvalidRelocation","unknown linked symbol",inst["id"],actual=target)
                        refs.append({"node":inst["id"],"symbol":target,"addend":-4,
                                     "kind":"call-pcrel32" if inst["mnemonic"]=="call" else "data-pcrel32"})
    return symbols,refs
