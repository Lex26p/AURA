"""Native byte-addressed aggregate and integer operations for data-model/1."""
import json

from frontend import Diagnostic
from structured_backend import Function


def direct_u64_field(plan, fn, stmt):
    """Recognize a checked, infallible return of an entire Copy U64 field."""
    if (len(stmt) != 2 or not isinstance(stmt[1], str) or fn["body"] != [stmt]
            or fn["result"] != "U64" or fn.get("resultMode") != "copy"
            or fn.get("parameterModes") != ["copy"] or len(fn["params"]) != 1
            or fn.get("abi") != "aura-private/1" or fn.get("domain") != "entry-or-private"
            or fn["id"] == plan["entry"] or fn.get("lifetimeBasis") is not None
            or any(fn.get(key) != [] for key in ("locals", "calls", "cleanup", "effects", "directEffects"))):
        return None
    other_profiles = ("regionModel", "machineModel", "executionModel", "scalarFP",
                      "nominalGenerics", "libraryModules")
    if (plan.get("format") != "AURA.Core1.StructuredPlan/2" or plan.get("dataModel") != 1
            or any(plan.get(key) for key in other_profiles)):
        return None

    param = fn["params"][0]
    path = stmt[1].split(".")
    if (len(param) != 2 or len(path) != 2 or path[0] != param[0]
            or fn.get("exprTypes", {}).get(json.dumps(stmt[1], ensure_ascii=False)) != "U64"):
        return None
    record = plan["types"][param[1]]
    scalar = plan["types"]["U64"]
    for layout in (record, scalar):
        if (layout.get("version") != 1 or layout.get("copy") is not True or layout.get("ownership") != "copy"
                or layout.get("lifetime") != "owned-value"
                or (layout.get("size"), layout.get("align"), layout.get("words")) != (8, 8, 1)):
            return None
    if (record.get("kind") != "record" or record.get("representation") != "native"
            or not record.get("identity") or record.get("fields") != [[path[1], "U64"]]
            or record.get("offsets") != [0] or scalar.get("identity") != "core.U64"
            or scalar.get("kind") != "scalar" or scalar.get("representation") != "scalar"
            or scalar.get("bits") != 64 or scalar.get("signed") is not False):
        return None

    operations = fn.get("operations", [])
    if len(operations) != 1 or not fn.get("definition"):
        return None
    row = operations[0]
    operand = {"index": 1, "kind": "value", "ownership": "copy", "path": [1], "type": "U64"}
    expected = {"id": fn["definition"] + ":body/0", "role": "statement", "opcode": "return",
                "sourceOp": "return", "sourcePath": [0], "path": [0], "inputs": [operand],
                "result": "Unit", "resultMode": "copy", "effects": [], "lifetimeBasis": None}
    if stmt[0] != "return" or row != expected:
        return None
    return {"rule": "copy-u64-field-return/1", "source": row["id"], "operandPath": [0, 1],
            "place": stmt[1], "destination": "abi.result", "elided": "temporary-copy"}


class DataFunction(Function):
    def size(self,t):
        return self.types[t]["size"]

    def slot(self,words):
        # The ABI uses signed disp32 relative to the activation record.
        if words*8+self.depth > (1<<31)-32:
            raise Diagnostic("FrameDisplacementLimit", self.fn["id"], "backend", "semantic")
        return super().slot(words)

    def copy_type(self,t):
        size=self.size(t)
        if size in (1,2,4,8):
            suffix,reg={1:("b","%al"),2:("w","%ax"),4:("l","%eax"),8:("q","%rax")}[size]
            self.emit(f"mov{suffix} (%rsi),{reg}",f"mov{suffix} {reg},(%rdi)")
        else:
            self.emit(f"movabsq ${size},%rcx","rep movsb")

    def clear_ptr(self,t,reg):
        if reg!="%rdi":
            self.emit(f"movq {reg},%rdi")
        self.emit(f"movabsq ${self.size(t)},%rcx","xor %eax,%eax","rep stosb")

    def field(self,t,name):
        desc=self.types[t]
        for (field,child),offset in zip(desc["fields"],desc["offsets"],strict=True):
            if field==name:
                return child,offset
        raise ValueError(f"unresolved field {t}.{name}")

    def address(self,place,reg):
        if isinstance(place,str):
            root,*fields=place.split(".")
            typ=super().address(root,reg)
            offset=0
            for field in fields:
                typ,delta=self.field(typ,field)
                offset+=delta
            if offset >= 1<<31:
                self.emit(f"movabsq ${offset},%r11",f"addq %r11,{reg}")
            elif offset:
                self.emit(f"addq ${offset},{reg}")
            return typ
        if "operations" not in self.fn:
            key=json.dumps(place,separators=(",",":"),ensure_ascii=False)
            place=self.fn.get("placeForms",{}).get(key,place)
        op,parent,part=place
        if op=="at":
            idx=self.value(part)
            return self.element_address(parent,idx,reg)
        t=self.address(parent,reg)
        child,offset=self.field(t,part)
        if offset:
            self.emit(f"movabsq ${offset},%r11",f"addq %r11,{reg}")
        return child

    def integer_layout(self,t):
        desc=self.types[t]
        return desc.get("bits",self.size(t)*8),desc.get("signed",False)

    def load_rax(self,t,slot):
        bits,signed=self.integer_layout(t)
        op={8:"movsbq" if signed else "movzbq",16:"movswq" if signed else "movzwq",
            32:"movslq" if signed else "movl",64:"movq"}[bits]
        self.emit(f"{op} {slot}(%rbp),{'%eax' if op=='movl' else '%rax'}")

    def store_rax(self,t,dest):
        bits,_=self.integer_layout(t)
        suffix,reg={8:("b","%al"),16:("w","%ax"),32:("l","%eax"),64:("q","%rax")}[bits]
        self.emit(f"mov{suffix} {reg},{dest}(%rbp)")

    def value(self,expr):
        slot=super().value(expr)
        t=self.type_of(expr)
        if self.types[t]["kind"]=="scalar" and self.size(t)<8:
            self.load_rax(t,slot)
            self.emit(f"movq %rax,{slot}(%rbp)")
        return slot

    def element_address(self,collection,index,reg):
        t=self.address(collection,"%rdi")
        desc=self.types[t]
        child=desc["element"]
        size=self.size(child)
        self.emit(f"movq {index}(%rbp),%rax")
        if desc["kind"]=="array":
            self.emit(f"movabsq ${desc['length']},%r11","cmpq %r11,%rax")
        else:
            self.emit("cmpq 8(%rdi),%rax")
        self.emit(f"jae {self.trap}")
        if desc["kind"]!="array":
            self.emit("movq (%rdi),%rdi")
        self.emit(f"movabsq ${size},%r11","imulq %r11,%rax","addq %rdi,%rax")
        if reg!="%rax":
            self.emit(f"movq %rax,{reg}")
        return child

    def emit_copy_to_slot(self,t,dest):
        self.emit(f"leaq {dest}(%rbp),%rdi")
        self.copy_type(t)

    def expression(self,expr,dest):
        t=self.type_of(expr)
        if isinstance(expr,int):
            self.emit(f"movabsq ${int(expr)},%rax")
            self.store_rax(t,dest)
            return
        if isinstance(expr,str):
            self.address(expr,"%rsi")
            self.emit_copy_to_slot(t,dest)
            return
        op,*args=expr
        if op.startswith("fp."):
            from scalar_fp import emit
            emit(self,expr,dest)
        elif op in ("at","member"):
            self.address(expr,"%rsi")
            self.emit_copy_to_slot(t,dest)
        elif op in ("sizeof","alignof","offsetof"):
            desc=self.types[args[0]]
            value=self.field(args[0],args[1])[1] if op=="offsetof" else desc["size" if op=="sizeof" else "align"]
            self.emit(f"movabsq ${value},%rax",f"movq %rax,{dest}(%rbp)")
        elif op=="int":
            self.emit(f"movabsq ${int(args[1])},%rax")
            self.store_rax(t,dest)
        elif op in ("as","as.ok"):
            target,source=args
            slot=self.value(source)
            self.emit(f"movq {slot}(%rbp),%rax")
            self.convert(self.type_of(source),target,op=="as.ok")
            self.store_rax(t,dest)
        elif op=="record":
            desc=self.types[t]
            self.zero(dest,self.words(t))
            for (_,child),offset,sub in zip(desc["fields"],desc["offsets"],args[1:],strict=True):
                slot=self.value(sub)
                self.emit(f"leaq {slot}(%rbp),%rsi")
                self.emit_copy_to_slot(child,dest+offset)
        elif op=="field":
            source,field=args
            slot=self.value(source)
            child,offset=self.field(self.type_of(source),field)
            self.emit(f"leaq {slot+offset}(%rbp),%rsi")
            self.emit_copy_to_slot(child,dest)
        elif op=="variant":
            typ,tag,*payload=args
            index,child=self.variant(typ,tag)
            self.zero(dest,self.words(typ))
            self.emit(f"movl ${index},{dest}(%rbp)")
            if payload:
                slot=self.value(payload[0])
                self.emit(f"leaq {slot}(%rbp),%rsi")
                self.emit_copy_to_slot(child,dest+self.types[typ]["payloadOffset"])
        elif op in ("payload","is"):
            source,tag=args
            slot=self.value(source)
            typ=self.type_of(source)
            index,child=self.variant(typ,tag)
            self.emit(f"cmpl ${index},{slot}(%rbp)")
            if op=="is":
                self.emit(f"sete {dest}(%rbp)")
            else:
                self.emit(f"jne {self.trap}",f"leaq {slot+self.types[typ]['payloadOffset']}(%rbp),%rsi")
                self.emit_copy_to_slot(child,dest)
        elif op=="len":
            typ=self.address(args[0],"%rdi")
            desc=self.types[typ]
            self.emit(f"movabsq ${desc['length']},%rax" if desc["kind"]=="array" else "movq 8(%rdi),%rax",
                      f"movq %rax,{dest}(%rbp)")
        elif op=="reserve":
            place,count=args
            slot=self.value(count)
            typ=self.address(place,"%rdi")
            width=self.size(self.types[typ]["element"])
            self.emit(f"movabsq ${width},%rsi",f"movq {slot}(%rbp),%rdx","call "+self.vec_reserve)
            self.store_rax(t,dest)
        elif op=="get":
            vec,index=args
            slot=self.value(index)
            self.element_address(vec,slot,"%rsi")
            self.emit_copy_to_slot(t,dest)
        elif op in ("read","eof"):
            self.emit("call aura_r11_"+op)
            self.store_rax(t,dest)
        elif op in ("and","or"):
            end=self.label()
            lhs=self.value(args[0])
            self.emit(f"movb {lhs}(%rbp),%al","testb %al,%al",("je " if op=="and" else "jne ")+end)
            rhs=self.value(args[1])
            self.emit(f"movb {rhs}(%rbp),%al",end+":",f"movb %al,{dest}(%rbp)")
        elif op in ("not","bit.not"):
            slot=self.value(args[0])
            self.emit(f"movq {slot}(%rbp),%rax","xorq $1,%rax" if op=="not" else "notq %rax")
            self.store_rax(t,dest)
        elif op=="call":
            self.call(args[0],args[1:],dest)
        else:
            self.binary(op,args,dest)

    def convert(self,source,target,predicate):
        source_bits,source_signed=self.integer_layout(source)
        target_bits,target_signed=self.integer_layout(target)
        failed=self.label() if predicate else self.trap
        done=self.label()
        source_min=-(1<<(source_bits-1)) if source_signed else 0
        target_min=-(1<<(target_bits-1)) if target_signed else 0
        source_max=(1<<(source_bits-int(source_signed)))-1
        target_max=(1<<(target_bits-int(target_signed)))-1
        if source_min<target_min:
            self.emit(f"movabsq ${target_min},%r11","cmpq %r11,%rax",f"jl {failed}")
        if source_max>target_max:
            self.emit(f"movabsq ${target_max},%r11","cmpq %r11,%rax",("jg " if source_signed else "ja ")+failed)
        if predicate:
            self.emit("movl $1,%eax",f"jmp {done}",failed+":","xorl %eax,%eax",done+":")

    def binary(self,op,args,dest):
        left=self.value(args[0])
        right=self.value(args[1])
        t=self.type_of(args[0])
        bits,signed=self.integer_layout(t)
        self.emit(f"movq {left}(%rbp),%rax",f"movq {right}(%rbp),%rcx")
        comparisons={"==":"e","!=":"ne","<":"l" if signed else "b","<=":"le" if signed else "be",
                     ">":"g" if signed else "a",">=":"ge" if signed else "ae"}
        predicate=op.endswith(".ok")
        failed=self.label() if predicate else self.trap
        if op in comparisons:
            self.emit("cmpq %rcx,%rax","set"+comparisons[op]+" %al")
        elif op in ("bit.and","bit.or","xor"):
            self.emit({"bit.and":"andq","bit.or":"orq","xor":"xorq"}[op]+" %rcx,%rax")
        elif op in ("+","-","*","add.ok","sub.ok","mul.ok"):
            if op in ("*","mul.ok"):
                self.emit("imulq %rcx,%rax" if signed else "mulq %rcx")
            else:
                self.emit(("subq" if op in ("-","sub.ok") else "addq")+" %rcx,%rax")
            self.emit(("jo " if signed else "jc ")+failed)
            self.check_range(bits,signed,failed)
        elif op in ("shl","shr"):
            self.emit(f"cmpq ${bits},%rcx",f"jae {self.trap}")
            if op=="shl":
                self.emit("movq %rax,%rdx","shlq %cl,%rax","movq %rax,%r8",
                          ("sarq" if signed else "shrq")+" %cl,%rax","cmpq %rdx,%rax",f"jne {self.trap}","movq %r8,%rax")
                self.check_range(bits,signed,self.trap)
            else:
                self.emit(("sarq" if signed else "shrq")+" %cl,%rax")
        elif op in ("/","%"):
            self.emit("testq %rcx,%rcx",f"jz {self.trap}")
            if signed:
                safe=self.label()
                self.emit("cmpq $-1,%rcx",f"jne {safe}",f"movabsq ${-(1<<(bits-1))},%rdx",
                          "cmpq %rdx,%rax",f"je {self.trap}",safe+":","cqto","idivq %rcx")
            else:
                self.emit("xorl %edx,%edx","divq %rcx")
            if op=="%":
                self.emit("movq %rdx,%rax")
        else:
            raise ValueError("unknown numeric operator "+op)
        if predicate:
            done=self.label()
            self.emit("movl $1,%eax",f"jmp {done}",failed+":","xorl %eax,%eax",done+":")
        self.store_rax("Bool" if predicate or op in comparisons else t,dest)

    def check_range(self,bits,signed,failed):
        if bits==64:
            return
        if signed:
            self.emit(f"cmpq ${-(1<<(bits-1))},%rax",f"jl {failed}")
        upper=(1<<(bits-int(signed)))-1
        self.emit(f"movabsq ${upper},%r11","cmpq %r11,%rax",("jg " if signed else "ja ")+failed)

    def statement(self,stmt):
        op,*args=stmt
        if op=="set":
            place,expr=args
            slot=self.value(expr)
            t=self.address(place,"%rdi")
            self.emit(f"leaq {slot}(%rbp),%rsi")
            self.copy_type(t)
        elif op=="put":
            place,index,expr=args
            idx=self.value(index)
            val=self.value(expr)
            t=self.element_address(place,idx,"%rdi")
            self.emit(f"leaq {val}(%rbp),%rsi")
            self.copy_type(t)
        elif op=="push":
            place,expr=args
            val=self.value(expr)
            t=self.address(place,"%rdx")
            child=self.types[t]["element"]
            self.emit("movq 8(%rdx),%rax","cmpq 16(%rdx),%rax",f"jae {self.trap}",
                      f"movabsq ${self.size(child)},%r11","imulq %r11,%rax","addq (%rdx),%rax",
                      "movq %rax,%rdi",f"leaq {val}(%rbp),%rsi")
            self.copy_type(child)
            self.emit("incq 8(%rdx)")
        elif op=="return":
            if args:
                direct = direct_u64_field(self.plan, self.fn, stmt)
                if direct is None:
                    val=self.value(args[0])
                    self.emit(f"leaq {val}(%rbp),%rsi")
                else:
                    self.address(args[0], "%rsi")
                    self.direct_destination = direct
                self.emit(f"movq {self.result}(%rbp),%rdi")
                self.copy_type(self.fn["result"])
            else:
                self.emit(f"movq {self.result}(%rbp),%rax","movb $0,(%rax)")
            self.emit(f"jmp {self.end}")
        else:
            super().statement(stmt)
