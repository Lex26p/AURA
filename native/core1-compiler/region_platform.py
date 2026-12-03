"""Typed boundary to the Linux provider selected by memory-regions/1."""
from hashlib import sha256

from data_layout import INTEGERS, describe
from data_ownership import is_place, overlaps, place_path
from frontend import require
from structured_semantic import demand


STATUS = ("Ok","Null","Type","Alignment","Origin","Stale","Space","Bounds","Overflow",
          "Permission","LinuxError","InvalidSize","OutOfMemory","Borrowed","Pending",
          "Uncertain","Consumed","Busy")
OWNERS = ("Mapping","FileOwner","PendingRelease")
PLATFORM_SYMBOLS = {"aura_region_"+s for s in ("op","base","reborrow","moved","drop",
                    "pending_drop","finished","vec_reserve","vec_finish","end_local")}


def types():
    return {"Mapping":describe("mapping",8,8,False), "FileOwner":describe("fileOwner",8,8,False),
            "PendingRelease":describe("pendingRelease",8,8,False),
            "AddressToken":describe("addressToken",64,8,True),
            "RegionStatus":describe("sum",8,4,True,variants=[[s,"Unit"] for s in STATUS],
                                    tagBytes=4,payloadOffset=4)}


def layout(t):
    if t.startswith("Raw<") and t.endswith(">"):
        return describe("raw",64,8,True,element=t[4:-1])
    return None


# Each signature specifies places and U64 value operands. Suffix ! marks a
# modified place. V is a bit-valid ordinary value, v! its mutable destination.
OPS = {
    "region.anon":(1,"m! u u u u"), "region.open":(2,"f! bytes u u u"),
    "region.file":(3,"m! f u u u u u"), "region.resize":(4,"m! u"),
    "region.sync":(5,"m"), "region.close":(6,"resource! p!"),
    "region.retry":(7,"p!"), "region.park":(8,"p!"),
    "region.check":(9,"m u u u"), "region.id":(10,"owner"),
    "region.length":(11,"m"), "region.generation":(12,"m"),
    "region.errno":(13,""), "region.live":(14,""), "region.parked":(15,""),
    "region.collect":(16,"p!"), "region.queued":(17,""), "region.provider":(18,"u"),
    "raw.of":(19,"raw! view"), "raw.add":(20,"raw! raw u"),
    "raw.token":(21,"token! raw"), "raw.from":(22,"raw! basis token u u"),
    "raw.cast":(23,"raw! raw u"), "raw.read":(24,"v! raw"), "raw.write":(25,"raw V"),
}
OBSERVATIONS = {"region.id","region.length","region.generation","region.errno","region.live",
                "region.parked","region.queued"}
NOMINAL = {"m":("Mapping",),"f":("FileOwner",),"p":("PendingRelease",),
           "resource":("Mapping","FileOwner"),"owner":OWNERS,"token":("AddressToken",)}


def type_id(t):
    return int.from_bytes(sha256(t.encode("utf-8")).digest()[:8],"little")


def checked_type_id(program,t):
    if not hasattr(program,"region_type_ids"):
        program.region_type_ids={}
    number=type_id(t)
    existing=program.region_type_ids.setdefault(number,t)
    demand(existing==t,"RegionTypeIdentityCollision",[existing,t])
    return number


def bit_valid(program,t):
    desc=program.layout(t)
    if desc["kind"]=="record":
        return all(bit_valid(program,f) for _,f in desc["fields"])
    if desc["kind"]=="array":
        return bit_valid(program,desc["element"])
    return t in INTEGERS


def check(body,op,args):
    if op not in OPS:
        return None
    code,signature=OPS[op]
    formals=signature.split()
    require(len(args)==len(formals),op+" arity")
    physical=[]
    actual=[]
    places=[]
    for kind,arg in zip(formals,args):
        mut=kind.endswith("!")
        kind=kind.rstrip("!")
        if kind in ("V","u"):
            demand(not body.call_effects(arg),"UnstableResourceOperand",arg)
            if kind=="u":
                value,t=body.expr(arg,"U64"),"U64"
                physical.append(["word",value])
            else:
                value,t=body.expression(arg)
                demand(bit_valid(body.p,t),"InvalidRawValue",t)
                physical.append(["temporary",value])
        else:
            require(is_place(arg),op+" requires a typed place")
            t=body.place(arg)
            desc=body.p.layout(t)
            if kind in NOMINAL:
                demand(t in NOMINAL[kind],"RegionOperandType",[op,t])
            elif kind=="raw":
                demand(desc["kind"]=="raw","ExpectedRawPointer",t)
                demand(bit_valid(body.p,desc["element"]),"InvalidRawValue",t)
            elif kind=="view":
                demand(t.startswith(("Ref<","Mut<")),"ExpectedRegionView",t)
            elif kind=="basis":
                demand(t=="Mapping" or t.startswith(("Ref<","Mut<")),"ExpectedRegionBasis",t)
            elif kind=="bytes":
                demand(desc["kind"]=="array" and desc["element"]=="U8","ExpectedPathBytes",t)
            elif kind=="v":
                demand(bit_valid(body.p,t),"InvalidRawValue",t)
            demand(body.guaranteed_alignment(arg)>=desc["align"],"UnalignedBorrow",arg)
            path=place_path(arg)
            for previous,other_mut in places:
                demand(not (mut or other_mut) or not overlaps(path,previous) or
                       op in ("raw.add","raw.cast") and previous==path,"BorrowConflict",arg)
            places.append((path,mut))
            physical.append(["place",arg])
        actual.append(t)
    constants=[]
    if op=="region.open":
        constants=[body.p.layout(actual[1])["length"]]
    elif op.startswith("raw."):
        if op=="raw.of":
            t=body.p.layout(actual[0])["element"]
            demand(actual[1] in ("Ref<"+t+">","Mut<"+t+">"),"RegionOperandType",[op,actual])
            constants=[checked_type_id(body.p,t),body.p.layout(t)["align"],3 if actual[1].startswith("Mut<") else 1]
        elif op=="raw.add":
            demand(actual[0]==actual[1],"RegionOperandType",[op,actual])
            constants=[body.p.layout(body.p.layout(actual[0])["element"])["size"]]
        elif op in ("raw.cast","raw.from"):
            t=body.p.layout(actual[0])["element"]
            constants=[checked_type_id(body.p,t)]
            if op=="raw.cast":
                constants += [body.p.layout(t)["align"],body.p.layout(t)["size"]]
            elif actual[1]=="Mapping":
                constants.append(0)
            else:
                constants.append(3 if actual[1].startswith("Mut<") else 1)
        elif op in ("raw.read","raw.write"):
            t=actual[0 if op=="raw.read" else 1]
            constants=[checked_type_id(body.p,t),body.p.layout(t)["size"],body.p.layout(t)["align"]]
    physical.extend(["literal",v] for v in constants)
    if op=="raw.of" or op=="raw.from" and actual[1]!="Mapping":
        physical.append(["scope",args[1]])
    return ["region.provider.op",code,*physical], "U64" if op in OBSERVATIONS else "RegionStatus"


def emit(fn,expr,dest):
    if not isinstance(expr,list) or expr[0]!="region.provider.op":
        return False
    _,code,*args=expr
    table=fn.slot(max(1,len(args)))
    for i,(kind,v) in enumerate(args):
        if kind=="place":
            fn.address(v,"%rax")
        elif kind=="scope":
            fn.addr_slot(fn.local_scope_slot(v),"%rax")
        elif kind=="literal":
            fn.emit(f"movabsq ${v},%rax")
        else:
            slot=fn.value(v)
            fn.emit(f"{'leaq' if kind=='temporary' else 'movq'} {slot}(%rbp),%rax")
        fn.emit(f"movq %rax,{table+8*i}(%rbp)")
    fn.emit(f"leaq {dest}(%rbp),%rdi",f"movl ${code},%esi",f"leaq {table}(%rbp),%rdx","call aura_region_op")
    return True


def close(fn,t,reg):
    if t not in OWNERS:
        return False
    fn.emit(f"movq ({reg}),%rax",f"movq $0,({reg})","movq %rax,%rdi",
            "call aura_region_pending_drop" if t=="PendingRelease" else "call aura_region_drop")
    return True


def move(fn,t,src):
    """Invalidate all region pointers whose owner changes, including aggregate children."""
    desc=fn.types[t]
    if t in ("Mapping","FileOwner"):
        fn.emit(f"movq ({src}),%rdi","call aura_region_moved")
        return
    if desc["copy"] or desc["kind"] not in ("record","sum","array","vec"):
        return
    base=fn.save_ptr(src)
    if desc["kind"]=="record":
        for (_,ft),off in zip(desc["fields"],desc["offsets"]):
            if not fn.types[ft]["copy"]:
                fn.emit(f"movq {base}(%rbp),%rdi",f"movabsq ${off},%r11","addq %r11,%rdi")
                move(fn,ft,"%rdi")
    elif desc["kind"]=="sum":
        end=fn.label()
        for i,(_,ft) in enumerate(desc["variants"]):
            if not fn.types[ft]["copy"]:
                skip=fn.label()
                fn.emit(f"movq {base}(%rbp),%rdi",f"cmpl ${i},(%rdi)",f"jne {skip}",
                        f"addq ${desc['payloadOffset']},%rdi")
                move(fn,ft,"%rdi")
                fn.emit(f"jmp {end}",skip+":")
        fn.emit(end+":")
    elif not fn.types[desc["element"]]["copy"]:
        ft=desc["element"]
        index=fn.slot(1)
        loop,end=fn.label(),fn.label()
        fn.emit(f"movq $0,{index}(%rbp)",loop+":",f"movq {index}(%rbp),%rax",f"movq {base}(%rbp),%rdi")
        if desc["kind"]=="vec":
            fn.emit("cmpq 8(%rdi),%rax",f"jae {end}","movq (%rdi),%rdi")
        else:
            fn.emit(f"movabsq ${desc['length']},%r11","cmpq %r11,%rax",f"jae {end}")
        fn.scale(ft,"%rax")
        fn.emit("addq %rax,%rdi")
        move(fn,ft,"%rdi")
        fn.emit(f"incq {index}(%rbp)",f"jmp {loop}",end+":")
