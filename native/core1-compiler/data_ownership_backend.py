"""Native transfer, lexical views and type-directed destruction of data-model values."""
from data_backend import DataFunction


class DataOwnedFunction(DataFunction):
    def addr_slot(self,slot,reg):
        self.emit(f"leaq {slot}(%rbp),{reg}")

    def save_ptr(self,reg):
        slot=self.slot(1)
        self.emit(f"movq {reg},{slot}(%rbp)")
        return slot

    def transfer_identity(self,t,reg):
        """Hook for providers that invalidate outstanding pointer generations on handoff."""

    def clear_object(self,t,reg):
        self.emit(f"movq {reg},%rdi",f"movq ${self.size(t)},%rcx","xorl %eax,%eax","rep stosb")

    def scale(self,typ,reg):
        size=self.size(typ)
        if size<=0x7fffffff:
            self.emit(f"imulq ${size},{reg}")
        else:
            self.emit(f"movabsq ${size},%r11",f"imulq %r11,{reg}")

    def transfer(self,t,place,dest):
        self.address(place,"%rsi")
        saved=self.save_ptr("%rsi")
        self.transfer_identity(t,"%rsi")
        self.addr_slot(dest,"%rdi")
        self.copy_type(t)
        self.emit(f"movq {saved}(%rbp),%rdi")
        self.clear_object(t,"%rdi")

    def sequence_info(self,place):
        """Capture descriptor, first-element address and current length in volatile rdx/r8/r9."""
        typ=self.address(place,"%rdx")
        desc=self.types[typ]
        if desc["kind"]=="array":
            self.emit("movq %rdx,%r8",f"movq ${desc['length']},%r9")
        else:
            self.emit("movq (%rdx),%r8","movq 8(%rdx),%r9")
        return desc["element"]

    def index_ptr(self,seq,idx):
        t=self.sequence_info(seq)
        self.emit(f"movq {idx}(%rbp),%rax","cmpq %r9,%rax",f"jae {self.trap}")
        self.scale(t,"%rax")
        self.emit("addq %rax,%r8")
        return t

    def close_ptr(self,t,reg):
        desc=self.types[t]
        if desc["copy"] or desc["kind"]=="slice":
            return
        saved=self.save_ptr(reg)
        if desc["kind"]=="record":
            for (_,ft),offset in reversed(list(zip(desc["fields"],desc["offsets"]))):
                if not self.types[ft]["copy"]:
                    self.emit(f"movq {saved}(%rbp),%rdi")
                    if offset<=0x7fffffff:
                        self.emit(f"addq ${offset},%rdi")
                    else:
                        self.emit(f"movabsq ${offset},%r11","addq %r11,%rdi")
                    self.close_ptr(ft,"%rdi")
        elif desc["kind"]=="sum":
            done=self.label()
            for tag,(_,ft) in enumerate(desc["variants"]):
                if not self.types[ft]["copy"]:
                    skip=self.label()
                    self.emit(f"movq {saved}(%rbp),%rdi",f"cmpl ${tag},(%rdi)",f"jne {skip}",
                              f"addq ${desc['payloadOffset']},%rdi")
                    self.close_ptr(ft,"%rdi")
                    self.emit(f"jmp {done}",skip+":")
            self.emit(done+":")
        elif desc["kind"] in ("vec","array"):
            ft=desc["element"]
            if not self.types[ft]["copy"]:
                index=self.slot(1)
                again,done=self.label(),self.label()
                self.emit(f"movq {saved}(%rbp),%rdi")
                self.emit("movq 8(%rdi),%rax" if desc["kind"]=="vec" else f"movq ${desc['length']},%rax",
                          f"movq %rax,{index}(%rbp)",again+":",f"cmpq $0,{index}(%rbp)",f"je {done}",
                          f"decq {index}(%rbp)",f"movq {saved}(%rbp),%rdi")
                if desc["kind"]=="vec":
                    self.emit("movq (%rdi),%rdi")
                self.emit(f"movq {index}(%rbp),%rax")
                self.scale(ft,"%rax")
                self.emit("addq %rax,%rdi")
                self.close_ptr(ft,"%rdi")
                self.emit(f"jmp {again}",done+":")
            if desc["kind"]=="vec":
                self.emit(f"movq {saved}(%rbp),%rdi",f"cmpq $0,(%rdi)")
                skip=self.label()
                self.emit(f"je {skip}",f"movq ${self.size(ft)},%rsi","call "+self.vec_drop,skip+":")

    def drop_at(self,t,slot):
        if not self.types[t]["copy"]:
            self.addr_slot(slot,"%rdi")
            self.close_ptr(t,"%rdi")

    def drop_parameters(self):
        for param in reversed(self.fn["params"]):
            ident,t,*mode=param
            if not mode and not self.types[t]["copy"]:
                self.address(ident,"%rdi")
                self.close_ptr(t,"%rdi")

    def erase(self,seq,index,dest=None):
        t=self.index_ptr(seq,index)
        at=self.save_ptr("%r8")
        header=self.save_ptr("%rdx")
        if dest is None:
            self.close_ptr(t,"%r8")
        else:
            self.transfer_identity(t,"%r8")
            self.emit("movq %r8,%rsi")
            self.addr_slot(dest,"%rdi")
            self.copy_type(t)
        # Move the remaining suffix down by one slot and invalidate its old tail.
        self.emit(f"movq {header}(%rbp),%rdx","decq 8(%rdx)","movq 8(%rdx),%rcx",f"subq {index}(%rbp),%rcx")
        self.scale(t,"%rcx")
        self.emit(f"movq {at}(%rbp),%rdi")
        if self.size(t)<=0x7fffffff:
            self.emit(f"leaq {self.size(t)}(%rdi),%rsi")
        else:
            self.emit(f"movabsq ${self.size(t)},%rsi","addq %rdi,%rsi")
        self.emit("rep movsb")
        self.clear_object(t,"%rdi")

    def reserve_status(self,place,count,dest,append=False):
        t=self.address(place,"%rdi")
        width=self.size(self.types[t]["element"])
        too_large,finish=self.label(),self.label()
        if append:
            self.emit("movq 8(%rdi),%rdx","addq $1,%rdx",f"jc {too_large}")
        else:
            self.emit(f"movq {count}(%rbp),%rdx")
        self.emit(f"movabsq ${((1<<63)-1)//width},%rax","cmpq %rax,%rdx",f"ja {too_large}",
                  f"movq ${width},%rsi","call "+self.vec_reserve,"testq %rax,%rax","setz %al",
                  "movzbl %al,%eax","addl %eax,%eax",f"jmp {finish}",too_large+":","movl $1,%eax",finish+":")
        self.emit(f"movl %eax,{dest}(%rbp)")

    def expression(self,expr,dest):
        if self.plan.get("nominalGenerics"):
            from nominal_backend import emit
            if emit(self,expr,dest):
                return
        if not isinstance(expr,list):
            return super().expression(expr,dest)
        op,*args=expr
        if op=="empty":
            self.addr_slot(dest,"%rdi")
            self.clear_object(args[0],"%rdi")
        elif op=="move":
            self.transfer(self.type_of(expr),args[0],dest)
        elif op=="reserve.result":
            count=self.value(args[1])
            self.addr_slot(dest,"%rdi")
            self.clear_object("StorageStatus","%rdi")
            self.reserve_status(args[0],count,dest)
        elif op in ("is.place","payload.place","take.variant"):
            t=self.address(args[0],"%rsi")
            tag,ft=self.variant(t,args[1])
            self.emit(f"cmpl ${tag},(%rsi)")
            if op=="is.place":
                self.emit("sete %al",f"movb %al,{dest}(%rbp)")
            else:
                self.emit(f"jne {self.trap}")
                saved=self.save_ptr("%rsi")
                self.emit(f"addq ${self.types[t]['payloadOffset']},%rsi")
                if op=="take.variant":
                    self.transfer_identity(ft,"%rsi")
                self.addr_slot(dest,"%rdi")
                self.copy_type(ft)
                if op=="take.variant":
                    self.emit(f"movq {saved}(%rbp),%rdi")
                    self.clear_object(t,"%rdi")
        elif op=="take":
            self.erase(args[0],self.value(args[1]),dest)
        elif op=="replace":
            idx=self.value(args[1])
            t=self.index_ptr(args[0],idx)
            old=self.save_ptr("%r8")
            new=self.value(args[2])
            self.emit(f"movq {old}(%rbp),%rsi")
            self.transfer_identity(t,"%rsi")
            self.addr_slot(dest,"%rdi")
            self.copy_type(t)
            self.addr_slot(new,"%rsi")
            self.emit(f"movq {old}(%rbp),%rdi")
            self.copy_type(t)
        else:
            super().expression(expr,dest)

    def scoped(self,op,args):
        place,*parts=args
        ident,body=parts[-2:]
        first=self.value(parts[0])
        count=self.value(parts[1]) if op=="with.slice" else None
        if op=="with.elem":
            t=self.index_ptr(place,first)
            slot=self.save_ptr("%r8")
            self.param_names.add(ident)
        else:
            t=self.sequence_info(place)
            self.emit(f"movq {first}(%rbp),%rax","cmpq %r9,%rax",f"ja {self.trap}","subq %rax,%r9",
                      f"cmpq {count}(%rbp),%r9",f"jb {self.trap}")
            self.scale(t,"%rax")
            self.emit("addq %rax,%r8")
            slot=self.slot(2)
            self.emit(f"movq %r8,{slot}(%rbp)",f"movq {count}(%rbp),%rax",f"movq %rax,{slot+8}(%rbp)")
            t="Slice<"+t+">"
        self.places[ident]=(t,slot)
        self.statements(body)
        self.places.pop(ident)
        self.param_names.discard(ident)

    def statement(self,stmt):
        op,*args=stmt
        if op in ("with.elem","with.slice"):
            self.scoped(op,args)
        elif op=="match":
            t=self.address(args[0],"%rsi")
            done=self.label()
            self.emit("movl (%rsi),%eax")
            for tag,body in args[1]:
                skip=self.label()
                i,_=self.variant(t,tag)
                self.emit(f"cmpl ${i},%eax",f"jne {skip}")
                self.statements(body)
                self.emit(f"jmp {done}",skip+":")
            self.emit(f"jmp {self.trap}",done+":")
        elif op=="drop":
            t=self.address(args[0],"%rdi")
            saved=self.save_ptr("%rdi")
            self.close_ptr(t,"%rdi")
            self.emit(f"movq {saved}(%rbp),%rdi")
            self.clear_object(t,"%rdi")
        elif op=="do" and not self.types[self.type_of(args[0])]["copy"]:
            self.drop_at(self.type_of(args[0]),self.value(args[0]))
        elif op=="set" and not self.types[self.type_of(args[1])]["copy"]:
            value=self.value(args[1])
            t=self.address(args[0],"%rdi")
            dst=self.save_ptr("%rdi")
            self.close_ptr(t,"%rdi")
            self.addr_slot(value,"%rsi")
            self.emit(f"movq {dst}(%rbp),%rdi")
            self.copy_type(t)
        elif op=="put" and not self.types[self.type_of(args[2])]["copy"]:
            idx=self.value(args[1])
            t=self.index_ptr(args[0],idx)
            dst=self.save_ptr("%r8")
            value=self.value(args[2])
            self.emit(f"movq {dst}(%rbp),%rdi")
            self.close_ptr(t,"%rdi")
            self.addr_slot(value,"%rsi")
            self.emit(f"movq {dst}(%rbp),%rdi")
            self.copy_type(t)
        elif op in ("remove","pop"):
            if op=="pop":
                self.sequence_info(args[0])
                self.emit("subq $1,%r9",f"jc {self.trap}")
                idx=self.save_ptr("%r9")
            else:
                idx=self.value(args[1])
            self.erase(args[0],idx)
        elif op=="try.push":
            seq,owner,status,yes,no=args
            slot=self.slot(self.words("StorageStatus"))
            self.addr_slot(slot,"%rdi")
            self.clear_object("StorageStatus","%rdi")
            self.reserve_status(seq,None,slot,append=True)
            self.address(status,"%rdi")
            self.addr_slot(slot,"%rsi")
            self.copy_type("StorageStatus")
            refused,done=self.label(),self.label()
            self.emit(f"cmpl $0,{slot}(%rbp)",f"jne {refused}")
            t=self.sequence_info(seq)
            self.scale(t,"%r9")
            self.emit("addq %r8,%r9")
            dst=self.save_ptr("%r9")
            hdr=self.save_ptr("%rdx")
            self.address(owner,"%rsi")
            src=self.save_ptr("%rsi")
            self.transfer_identity(t,"%rsi")
            self.emit(f"movq {dst}(%rbp),%rdi")
            self.copy_type(t)
            self.emit(f"movq {src}(%rbp),%rdi")
            self.clear_object(t,"%rdi")
            self.emit(f"movq {hdr}(%rbp),%rdx","incq 8(%rdx)")
            self.statements(yes)
            self.emit(f"jmp {done}",refused+":")
            self.statements(no)
            self.emit(done+":")
        else:
            super().statement(stmt)
