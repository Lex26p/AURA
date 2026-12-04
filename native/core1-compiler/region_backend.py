"""Lower R13 lexical lifetime scopes and checked byte ranges to the existing native ABI."""
from data_ownership_backend import DataOwnedFunction


class RegionFunction(DataOwnedFunction):
    def __init__(self,plan,fn,functions=None):
        super().__init__(plan,fn,functions)
        self.cookies={}
        for ident,typ,*_ in fn["params"]:
            self.cookies.update(self.scope_slots(ident,typ))
        self.parameter_cookies=list(self.cookies.values())
        self.active_cookies=self.parameter_cookies.copy()

    def scope_slots(self,place,typ):
        desc=self.types[typ]
        if not desc.get("borrowed"):
            return {}
        if desc["kind"]=="reference":
            return {place:self.slot(1)}
        return {key:slot for field,child in desc["fields"]
                for key,slot in self.scope_slots(place+"."+field,child).items()}

    def local_scope_slot(self,place):
        return self.cookies[place]

    def end_scope(self,slot):
        done=self.label()
        self.emit(f"cmpq $0,{slot}(%rbp)",f"je {done}",f"leaq {slot}(%rbp),%rdi",
                  "call aura_region_end_local",done+":")

    def statements(self,body):
        if body is self.fn["body"]:
            for cookie in self.parameter_cookies:
                self.emit(f"movq $0,{cookie}(%rbp)")
        super().statements(body)

    def reborrow(self,basis):
        cookie=self.local_scope_slot(basis)
        # The seventh SysV argument follows the return address. Keep RSP aligned at CALL.
        self.emit("subq $16,%rsp",f"leaq {cookie}(%rbp),%r11","movq %r11,(%rsp)",
                  "call aura_region_reborrow","addq $16,%rsp","testq %rax,%rax")

    def transfer_identity(self,t,reg):
        from region_platform import move
        if not self.types[t]["copy"]:
            origin=self.save_ptr(reg)
            move(self,t,reg)
            self.emit(f"movq {origin}(%rbp),{reg}")

    def close_ptr(self,t,reg):
        from region_platform import close
        if not close(self,t,reg):
            super().close_ptr(t,reg)

    def checked_length(self,count,element):
        slot=self.value(count)
        width=self.size(element)
        self.emit(f"movq {slot}(%rbp),%rax",f"movabsq ${((1<<63)-1)//width},%r11",
                  "cmpq %r11,%rax",f"ja {self.trap}")
        self.scale(element,"%rax")
        return self.save_ptr("%rax")

    def check_view_alignment(self,element,dest):
        alignment=self.types[element]["align"]
        if alignment>1:
            self.emit(f"testq ${alignment-1},{dest}(%rbp)",f"jne {self.trap}")

    def loan(self,expr,dest):
        op,typ,place,offset,count=expr
        definition=self.types[typ]
        element=definition["element"]
        length=self.checked_length(count,element)
        rights=3 if definition["mutable"] else 1
        if op=="loan.raw":
            from hashlib import sha256
            type_id=int.from_bytes(sha256(element.encode("utf8")).digest()[:8],"little")
            self.address(place,"%rsi")
            basis=self.save_ptr("%rsi")
            self.address(offset,"%rdx")
            self.emit(f"movq {basis}(%rbp),%rsi",f"movq {length}(%rbp),%rcx",
                      f"movabsq ${type_id},%r8",f"movl ${rights},%r9d")
            self.addr_slot(dest,"%rdi")
            self.reborrow(place)
            self.emit(f"jne {self.trap}")
            self.check_view_alignment(element,dest)
            return
        first=self.value(offset)
        parent=self.address(place,"%rdi")
        if parent=="Mapping":
            self.emit("movq (%rdi),%rdi",f"movq {first}(%rbp),%rsi",f"movq {length}(%rbp),%rdx",
                      f"movl ${rights},%ecx",f"leaq {dest}(%rbp),%r8","call aura_region_base",
                      "testq %rax,%rax",f"jne {self.trap}")
            self.check_view_alignment(element,dest)
            return
        parent_desc=self.types[parent]
        kind=parent_desc["kind"]
        self.emit("xorq %r9,%r9")
        if kind=="reference":
            self.emit("movq 8(%rdi),%rcx","movq 16(%rdi),%r9","movq (%rdi),%rdi")
        elif kind in ("vec","slice"):
            self.emit("movq 8(%rdi),%rcx","movq (%rdi),%rdi")
            self.scale(parent_desc["element"],"%rcx")
        else:
            self.emit(f"movabsq ${self.size(parent)},%rcx")
        self.emit(f"movq {first}(%rbp),%rax","cmpq %rcx,%rax",f"ja {self.trap}","subq %rax,%rcx",
                  f"movq {length}(%rbp),%rdx","cmpq %rcx,%rdx",f"ja {self.trap}","addq %rax,%rdi",
                  f"jc {self.trap}")
        align=self.types[element]["align"]
        if align>1:
            self.emit(f"testq ${align-1},%rdi",f"jne {self.trap}")
        self.emit(f"movq %rdi,{dest}(%rbp)",f"movq %rdx,{dest+8}(%rbp)",f"movq %r9,{dest+16}(%rbp)")

    def referent(self,place,index):
        first=self.value(index)
        typ=self.address(place,"%rdx")
        element=self.types[typ]["element"]
        width=self.size(element)
        self.emit(f"movq {first}(%rbp),%rax",f"movabsq ${((1<<63)-1)//width},%r11","cmpq %r11,%rax",f"ja {self.trap}")
        self.scale(element,"%rax")
        self.emit("movq 8(%rdx),%rcx","cmpq %rcx,%rax",f"ja {self.trap}","subq %rax,%rcx",
                  f"movabsq ${width},%r11","cmpq %r11,%rcx",f"jb {self.trap}","addq (%rdx),%rax")
        return element

    def expression(self,expr,dest):
        if isinstance(expr,list):
            op,*args=expr
            if op in ("loan","loan.raw"):
                return self.loan(expr,dest)
            if op=="load.ref":
                t=self.referent(*args)
                self.emit("movq %rax,%rsi")
                return self.emit_copy_to_slot(t,dest)
            if op=="region.guarded":
                basis,ptr,provider=args
                _,code,*words=provider
                typ,size=(v for _,v in words[-3:-1])
                saved=self.slot(3)
                self.address(basis,"%rsi")
                source=self.save_ptr("%rsi")
                self.address(ptr,"%rdx")
                self.addr_slot(saved,"%rdi")
                self.emit(f"movq {source}(%rbp),%rsi",f"movabsq ${size},%rcx",f"movabsq ${typ},%r8",
                          f"movl ${1 if code==24 else 3},%r9d")
                self.reborrow(basis)
                failed,done=self.label(),self.label()
                self.emit(f"jne {failed}")
                from region_platform import emit
                emit(self,provider,dest)
                self.emit(f"jmp {done}",failed+":",f"movq %rax,{dest}(%rbp)",done+":")
                return
            if isinstance(op,str) and (op.startswith(("region.","raw.")) or op=="platform"):
                from region_platform import emit
                if emit(self,expr,dest):
                    return
        return super().expression(expr,dest)

    def statement(self,stmt):
        op,*args=stmt
        if op=="with.loan":
            ident,expr,body=args
            slot=self.value(expr)
            self.places[ident]=(self.type_of(expr),slot)
            cookies=self.scope_slots(ident,self.type_of(expr))
            self.cookies.update(cookies)
            for cookie in cookies.values():
                self.emit(f"movq $0,{cookie}(%rbp)")
                self.active_cookies.append(cookie)
            self.statements(body)
            for place,cookie in reversed(list(cookies.items())):
                self.end_scope(cookie)
                self.active_cookies.pop()
                del self.cookies[place]
            del self.places[ident]
        elif op=="return" and self.active_cookies:
            val=self.value(args[0]) if args else None
            for cookie in reversed(self.active_cookies):
                self.end_scope(cookie)
            self.emit(f"movq {self.result}(%rbp),%rdi")
            if val is None:
                self.emit("movb $0,(%rdi)")
            else:
                self.addr_slot(val,"%rsi")
                self.copy_type(self.fn["result"])
            self.emit(f"jmp {self.end}")
        elif op=="store.ref":
            place,index,expr=args
            value=self.value(expr)
            element=self.referent(place,index)
            self.addr_slot(value,"%rsi")
            self.emit("movq %rax,%rdi")
            self.copy_type(element)
        else:
            super().statement(stmt)
