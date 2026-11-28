"""Frame codec for the Core0 compiler object. The native result selects all lowering operations."""
from copy import deepcopy
from pathlib import Path
import struct
import subprocess

from frame_layout import PLANES

FRAME = struct.Struct("<4096I")
SCALARS = {"U8":1,"U32":2,"Unit":3}
OPS = {"const":1,"construct":2,"call":3,"match":4,"add":5}
YIELDS = {"payload":1,"const":2,"widen":3,"equal":4}
LOWER = {11:"const",12:"pack",13:"call",14:"switch",15:"add.checked"}
ERRORS = {1:"ResourceLimit",2:"UnknownType",3:"TypeVersionMismatch",4:"DuplicateDefinition",
          5:"PayloadTypeMismatch",6:"EmptySum",7:"UnknownVariant",8:"UnknownValue",9:"UseAfterMove",
          10:"CallSignatureMismatch",11:"UnknownFunction",12:"DuplicateArm",13:"NonExhaustiveMatch",
          14:"InvalidEntry",15:"UnsupportedOperation"}


class FrameError(Exception):
    def __init__(self, code, detail):
        self.code, self.detail = code, detail
        super().__init__(detail)


def uint(value):
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise FrameError("InvalidWord","wire integer outside U32")
    return value


def names(value):
    if isinstance(value,str):
        yield value
    elif isinstance(value,dict):
        for child in value.values():
            yield from names(child)
    elif isinstance(value,list):
        for child in value:
            yield from names(child)


class Codec:
    def __init__(self, types, functions, entry):
        self.types, self.functions = types, functions
        self.words = [0]*4096
        # Ordered string atoms allow the native compiler to compare stable
        # variant IDs, independent of the incoming declaration order.
        atoms = sorted(set(names([types,functions,entry])), key=lambda x:x.encode("utf8"))
        self.atoms = {atom:i for i,atom in enumerate(atoms,4)}
        self.strings = {i:atom for atom,i in self.atoms.items()}
        self.slots = {}
        self.refs = []
        self.encode(entry)

    def atom(self,name):
        return self.atoms[name]

    def typ(self,t):
        if isinstance(t,str):
            return (SCALARS[t] if t in SCALARS else self.atom(t)),0
        return self.atom(t["sum"]),uint(t["version"])

    def value(self,fn,name):
        if name is None:
            return 0
        slot = self.slots.setdefault((fn,name),len(self.slots)+1)
        if slot>160:
            raise FrameError("ResourceLimit","value slots")
        return slot

    def put(self,plane,i,v):
        self.words[PLANES[plane]+i] = uint(v)

    def encode(self,entry):
        variants = [v for t in self.types for v in t["variants"]]
        operations = [op for f in self.functions for op in f["ops"]]
        arms = [arm for op in operations for arm in op.get("arms",[])]
        counts = [len(x) for x in (self.types,variants,self.functions,operations,arms)]
        if any(n>limit for n,limit in zip(counts,[16,64,32,128,128],strict=True)):
            raise FrameError("ResourceLimit","input exceeds R2 table capacity")
        self.words[:6] = [*counts,self.atom(entry)]
        vpos = 0
        for i,t in enumerate(self.types):
            tid = self.atom(t["id"])
            self.put("TYPE",i,tid)
            self.put("VER",i,t["version"])
            for variant in t["variants"]:
                self.put("VOWNER",vpos,tid)
                self.put("VNAME",vpos,self.atom(variant["id"]))
                self.put("VPAY",vpos,self.typ(variant["payload"])[0])
                vpos += 1
        opos = apos = 0
        for i,fn in enumerate(self.functions):
            name = fn["id"]
            self.put("FNAME",i,self.atom(name))
            self.put("FRET",i,self.value(name,fn["ret"]))
            result,version = self.typ(fn["result"])
            self.put("FRESULT",i,result)
            self.put("FRVER",i,version)
            if len(fn["params"])>1:
                raise FrameError("ResourceLimit","R2 function parameter capacity")
            if fn["params"]:
                param, = fn["params"]
                kind,rev = self.typ(param["type"])
                self.put("FSLOT",i,self.value(name,param["id"]))
                self.put("FPARAM",i,kind)
                self.put("FPVER",i,rev)
            for op in fn["ops"]:
                kind = op["op"]
                self.refs.append((name,op["id"]))
                self.put("OP",opos,OPS.get(kind,0))
                self.put("OFN",opos,self.atom(name))
                self.put("DEST",opos,self.value(name,op["id"]))
                if kind=="call":
                    self.put("TARGET",opos,self.atom(op["function"]))
                    self.put("A",opos,self.value(name,op["arg"]))
                elif kind in ("construct","const","add","match"):
                    k,rev = self.typ(op["type"])
                    self.put("TARGET",opos,k)
                    self.put("TVER",opos,rev)
                    if kind=="construct":
                        self.put("A",opos,self.value(name,op["value"]))
                        self.put("B",opos,self.atom(op["variant"]))
                    elif kind=="match":
                        self.put("A",opos,self.value(name,op["value"]))
                        self.put("B",opos,self.typ(op["result"])[0])
                        for arm in op["arms"]:
                            self.put("AOP",apos,opos+1)
                            self.put("ANAME",apos,self.atom(arm["variant"]))
                            self.put("AYIELD",apos,YIELDS.get(arm["yield"],0))
                            self.put("ALIT",apos,arm.get("value",0))
                            apos += 1
                    elif kind=="const":
                        self.put("LIT",opos,op["value"])
                    else:
                        self.put("A",opos,self.value(name,op["left"]))
                        self.put("B",opos,self.value(name,op["right"]))
                        self.put("LIT",opos,op["overflow"])
                opos += 1

    def decode(self,out,code):
        def field(plane,index):
            return out[PLANES[plane]+index]
        if code==1:
            error = ERRORS.get(out[8])
            if error is None:
                raise RuntimeError("invalid diagnostic from native Core1 compiler")
            failure = {"status":"Rejected","code":error}
            if out[9]:
                failure["function"],failure["operation"] = self.refs[out[9]-1]
            return failure
        if code!=0 or out[8] or out[10]!=1:
            raise RuntimeError("invalid success frame from native Core1 compiler")
        scalars = {s:name for name,s in SCALARS.items()}
        yields = {v:k for k,v in YIELDS.items()}
        types,functions = deepcopy((self.types,self.functions))
        vpos=opos=apos=0
        for t in types:
            for v in t["variants"]:
                v["tag"]=field("VTAG",vpos)
                vpos+=1
        for fn in functions:
            for op in fn["ops"]:
                slot = field("DEST",opos)
                typ = field("LOCAL",slot)
                op["resolvedType"] = (scalars[typ] if typ in scalars else
                                      {"sum":self.strings[typ],"version":field("LVER",slot)})
                op["lower"] = LOWER[field("LOWER",opos)]
                if op["lower"]=="pack":
                    op.update(tag=field("TAG",opos),payloadType=scalars[field("PAY",opos)])
                elif op["lower"]=="call":
                    op["resolvedCallee"] = functions[field("TAG",opos)-1]["id"]
                elif op["lower"]=="switch":
                    for arm in op["arms"]:
                        arm.update(tag=field("ATAG",apos),payloadType=scalars[field("APAY",apos)],
                                   lower=yields[field("ACTION",apos)])
                        apos+=1
                opos+=1
        return {"status":"Accepted","functions":functions,"types":types}


def analyze(executable: Path, types: list, functions: list, entry: str) -> dict:
    try:
        codec = Codec(types,functions,entry)
    except FrameError as error:
        return {"status":"Rejected","code":error.code,"detail":error.detail}
    run = subprocess.run([str(Path(executable).resolve())],input=FRAME.pack(*codec.words),
                         capture_output=True,timeout=30)
    if len(run.stdout)!=FRAME.size or run.stderr:
        raise RuntimeError(f"Core1 compiler transport failure, exit {run.returncode}")
    return codec.decode(FRAME.unpack(run.stdout),run.returncode)
