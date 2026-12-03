"""Compose the system-machine/1 operations with the ordinary R13 admission and emitter."""
from dataclasses import replace
import re

from data_layout import describe
from data_ownership import is_place, place_path
from frontend import fields, name, require
from region_backend import RegionFunction
from region_semantic import RegionBody
from structured_semantic import demand
from machine_ops import MachineBodyMixin, MachineFunctionMixin
import machine_abi
import machine_abi_backend
import machine_ops


FILE_IO = {"file.read":0, "file.write":1, "file.pread":17, "file.pwrite":18}
STARTUP = {"start.argc", "start.alignment", "static.read", "static.write"}


def types():
    return {**machine_ops.types(), "IoResult":describe("record",24,8,True,
            fields=[["status","RegionStatus"],["bytes","USize"],["errno","U64"]],
            offsets=[0,8,16],representation="native")}


def configure(program, model):
    machine_abi.configure(program,model)
    program.startup = None
    for module in model["modules"]:
        if "startup" not in module:
            continue
        demand(module["id"]==program.entry[0] and program.startup is None,
               "StartupOwner",module["id"])
        startup = module["startup"]
        fields(startup,"symbol","statics")
        symbol = startup["symbol"]
        demand(isinstance(symbol,str) and re.fullmatch(r"aura_entry_[A-Za-z][A-Za-z0-9_]*",symbol),
               "StartupSymbol",symbol)
        statics = {}
        require(isinstance(startup["statics"],list),"expected startup objects")
        for row in startup["statics"]:
            require(isinstance(row,list) and len(row)==3,"expected U64 static declaration")
            ident,section,value = row
            name(ident)
            demand(ident not in statics and section in ("rodata","data","bss")
                   and type(value) is int and 0<=value<1<<64 and (section!="bss" or value==0),
                   "StaticDeclaration",row)
            statics[ident] = [section,value]
        program.startup = {"symbol":symbol,"statics":statics}


class MachineBody(MachineBodyMixin,RegionBody):
    def call_effects(self,expr):
        changed = super().call_effects(expr)
        changed.extend(machine_abi.mutations(self,expr))
        if isinstance(expr,list) and len(expr)>1 and isinstance(expr[0],str):
            if expr[0]=="region.protect" and is_place(expr[1]):
                changed.append(place_path(expr[1]))
            if expr[0] in FILE_IO:
                changed += [place_path(v) for v in expr[1:3] if is_place(v)]
        return changed

    def operator(self,op,args):
        if op in ("region.protect","region.access"):
            require(len(args)==(2 if op=="region.protect" else 4),op+" arity")
            demand(self.place(args[0])=="Mapping","ExpectedMapping",args[0])
            demand(not any(self.call_effects(v) for v in args[1:]),"UnstableResourceOperand",args)
            values = [self.expr(v,"U64") for v in args[1:]]
            return [op,args[0],*values],"RegionStatus"
        if op in FILE_IO:
            positional = op.startswith("file.p")
            writing = op in ("file.write","file.pwrite")
            require(len(args)==(4 if positional else 3),op+" arity")
            descriptor,view,count,*tail = args
            demand(self.place(descriptor)=="FileOwner","ExpectedFileOwner",descriptor)
            view_type = self.place(view)
            demand(view_type=="Mut<U8>" or writing and view_type=="Ref<U8>","FileIoLoan",view)
            self.verify_access([replace(f,mutable=not writing) for f in self.region_facts(view)])
            demand(not any(self.call_effects(v) for v in [count,*tail]),"UnstableResourceOperand",args)
            return [op,descriptor,view,self.expr(count,"USize"),*[self.expr(v,"U64") for v in tail]],"IoResult"
        if op in STARTUP:
            demand(self.p.startup is not None,"MissingStartupContract",op)
            require(len(args)=={"static.read":1,"static.write":2}.get(op,0),op+" arity")
            if args:
                demand(isinstance(args[0],str) and args[0] in self.p.startup["statics"],"UnknownStatic",args[0])
            if op=="static.write":
                demand(self.p.startup["statics"][args[0]][0]!="rodata","ReadOnlyStatic",args[0])
                return [op,args[0],self.expr(args[1],"U64")],"Unit"
            return [op,*args],"U64"
        result = machine_abi.operator(self,op,args)
        if result is None:
            result = machine_ops.operator(self,op,args)
        return result if result is not None else super().operator(op,args)


class MachineFunction(MachineFunctionMixin,RegionFunction):
    def slot(self,words):
        return super().slot((words+1)//2*2)

    def expression(self,expr,dest):
        if isinstance(expr,list) and expr and isinstance(expr[0],str):
            op,*args = expr
            if op in FILE_IO or op in ("region.protect","region.access"):
                io = op in FILE_IO
                values = [self.value(v) for v in args[2 if io else 1:]]
                self.address(args[0],"%rax")
                owner = self.save_ptr("%rax")
                if io:
                    self.address(args[1],"%rdx")
                    self.emit(f"movq {values[0]}(%rbp),%rcx",
                              f"movq {values[1]}(%rbp),%r8" if len(values)>1 else "xor %r8d,%r8d",
                              f"movl ${FILE_IO[op]},%r9d")
                else:
                    for slot,reg in zip(values,("%rdx","%rcx","%r8")):
                        self.emit(f"movq {slot}(%rbp),{reg}")
                self.emit(f"movq {owner}(%rbp),%rsi","movq (%rsi),%rsi")
                self.addr_slot(dest,"%rdi")
                symbol = "file_io" if io else op.split(".")[1]
                self.emit("call aura_machine_"+symbol)
                return
            if op in STARTUP:
                if op=="static.write":
                    value = self.value(args[1])
                    self.emit(f"movq {value}(%rbp),%rdi")
                self.emit("call "+startup_symbol(op,args),f"movq %rax,{dest}(%rbp)")
                return
            if machine_ops.emit(self,expr,dest) or machine_abi_backend.expression(self,expr,dest):
                return
        return super().expression(expr,dest)


def startup_symbol(op,args):
    prefix = "aura_machine_"+op.replace(".","_")
    return prefix+"_"+args[0].encode().hex() if args else prefix
