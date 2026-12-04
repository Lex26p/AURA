"""Lower affine channel transfers and lexical guards to the R15 hosted provider."""
from structured_backend import rounded


def endpoint(key):
    return "aura_exec_slot_"+key.encode().hex()


def payload(key):
    return "aura_exec_value_"+key.encode().hex()


def symbols(plan):
    return {"aura_exec_"+name for name in ("owner_start","owner_finish","channel_open","channel_send",
            "channel_receive","channel_close","channel_destroy","guard_begin","guard_end","guard_destroy",
            "resource_acquire","resource_id","resource_ticket","resource_release","resource_park","resource_collect","resource_stat")} | {
            endpoint(key) for key in (*plan["executionChannels"],*plan["executionMutexes"])} | {
            payload(key) for key in plan["executionMutexes"]}


class ExecutionOwnedFunction:
    def close_ptr(self,t,reg):
        if t=="TransferOwner":
            if reg!="%rdi":
                self.emit(f"movq {reg},%rdi")
            self.emit("movl $1,%esi","call aura_exec_resource_release")
        else:
            super().close_ptr(t,reg)

    def channel_expr(self,op,args,dest):
        key=args[0]
        if op=="channel.open":
            size=self.value(args[1])
            t=self.plan["executionChannels"][key]
            self.emit(f"movq {size}(%rbp),%rsi",f"movabsq ${self.size(t)},%rdx")
        else:
            self.emit(f"movl ${int(op=='channel.finish')},%esi")
        self.emit(f"leaq {endpoint(key)}(%rip),%rdi",
                  "call aura_exec_channel_"+("open" if op=="channel.open" else "close"),f"movq %rax,{dest}(%rbp)")

    def resource_expr(self,op,args,dest):
        if op in ("acquire","collect"):
            slots=[self.value(arg) for arg in args]
            for reg,value in zip(("%rdi","%rsi"),slots):
                self.emit(f"movq {value}(%rbp),{reg}")
            target=op
        elif op in ("live","parked","released"):
            self.emit(f"movl ${('live','parked','released').index(op)},%edi")
            target="stat"
        else:
            self.address(args[0],"%rdi")
            if op in ("release","retry"):
                self.emit(f"movl ${2 if op=='retry' else 0},%esi")
            target="release" if op=="retry" else op
        self.emit("call aura_exec_resource_"+target,f"movq %rax,{dest}(%rbp)")

    def expression(self,expr,dest):
        if isinstance(expr,list) and expr and isinstance(expr[0],str):
            op,*args=expr
            if op in ("channel.open","channel.close","channel.finish"):
                return self.channel_expr(op,args,dest)
            if op.startswith("resource."):
                return self.resource_expr(op[9:],args,dest)
        return super().expression(expr,dest)

    def channel_branch(self,op,args):
        key,place,status,yes,no=args
        t=self.plan["executionChannels"][key]
        if op=="channel.send":
            self.address(place,"%rsi")
            self.emit(f"movl ${int(not self.types[t]['copy'])},%edx")
        else:
            arrival=self.slot(self.words(t))
            self.addr_slot(arrival,"%rsi")
        self.emit(f"leaq {endpoint(key)}(%rip),%rdi","call aura_exec_channel_"+op.split(".")[1])
        result=self.save_ptr("%rax")
        self.address(status,"%rdi")
        refused,done=self.label(),self.label()
        self.emit(f"movq {result}(%rbp),%rax","movq %rax,(%rdi)","testq %rax,%rax",f"jnz {refused}")
        if op=="channel.receive":
            self.address(place,"%rdi")
            saved=self.save_ptr("%rdi")
            self.close_ptr(t,"%rdi")
            self.addr_slot(arrival,"%rsi")
            self.emit(f"movq {saved}(%rbp),%rdi")
            self.copy_type(t)
        self.statements(yes)
        self.emit(f"jmp {done}",refused+":")
        self.statements(no)
        self.emit(done+":")

    def unlock(self,key):
        self.emit(f"leaq {endpoint(key)}(%rip),%rdi","call aura_exec_guard_end",
                  "testq %rax,%rax",f"jnz {self.trap}")

    def protected(self,op,args):
        key,alias,yes,*no=args
        t=self.plan["executionMutexes"][key]
        mode={"with.lock":0,"with.tryLock":1,"with.read":2}[op]
        declined,done=self.label(),self.label()
        self.emit(f"leaq {endpoint(key)}(%rip),%rdi",f"movl ${mode},%esi","call aura_exec_guard_begin",
                  "testq %rax,%rax",f"jnz {declined if no else self.trap}",
                  f"leaq {payload(key)}(%rip),%rax")
        self.places[alias]=(t,self.save_ptr("%rax"))
        self.param_names.add(alias)
        self.held_guards=getattr(self,"held_guards",[])
        self.held_guards.append(key)
        self.statements(yes)
        self.held_guards.pop()
        self.param_names.remove(alias)
        del self.places[alias]
        self.unlock(key)
        if no:
            self.emit(f"jmp {done}",declined+":")
            self.statements(no[0])
            self.emit(done+":")

    def statement(self,stmt):
        op,*args=stmt
        if op in ("channel.send","channel.receive"):
            return self.channel_branch(op,args)
        if op in ("with.lock","with.tryLock","with.read"):
            return self.protected(op,args)
        if op=="return" and getattr(self,"held_guards",[]):
            # Evaluate while protected, retire nested loans, release, then transfer result.
            slot=self.value(args[0]) if args else None
            for cookie in reversed(self.active_cookies):
                self.end_scope(cookie)
            for key in reversed(self.held_guards):
                self.unlock(key)
            self.emit(f"movq {self.result}(%rbp),%rdi")
            if slot is None:
                self.emit("movb $0,(%rdi)")
            else:
                self.addr_slot(slot,"%rsi")
                self.copy_type(self.fn["result"])
            self.emit(f"jmp {self.end}")
            return
        return super().statement(stmt)


def assembly(plan):
    from machine_profile import MachineFunction

    class Finalizer(ExecutionOwnedFunction,MachineFunction):
        pass

    # The platform finalizer emits only runtime calls and has no application callees.
    cleanup=Finalizer(plan,{"id":"@execution.cleanup","params":[],"locals":[]},{})
    code=[".bss"]
    for key in (*plan["executionChannels"],*plan["executionMutexes"]):
        sym=endpoint(key)
        code.extend([".balign 8",".globl "+sym,sym+":",".zero 8"])
    for key,t in plan["executionMutexes"].items():
        sym=payload(key)
        info=plan["types"][t]
        code.extend([f".balign {info['align']}",".globl "+sym,sym+":",f".zero {info['size']}"])
        cleanup.emit(f"leaq {sym}(%rip),%rdi")
        cleanup.close_ptr(t,"%rdi")
        cleanup.emit(f"leaq {endpoint(key)}(%rip),%rdi","call aura_exec_guard_destroy")
    for key,t in plan["executionChannels"].items():
        start,end=cleanup.label(),cleanup.label()
        temp=cleanup.slot(cleanup.words(t))
        cleanup.emit(start+":",f"leaq {endpoint(key)}(%rip),%rdi",f"leaq {temp}(%rbp),%rsi",
                     "call aura_exec_channel_receive","testq %rax,%rax",f"jnz {end}")
        cleanup.addr_slot(temp,"%rdi")
        cleanup.close_ptr(t,"%rdi")
        cleanup.emit(f"jmp {start}",end+":",f"leaq {endpoint(key)}(%rip),%rdi","call aura_exec_channel_destroy")
    code.extend([".text",".globl aura_exec_owner_finish",".type aura_exec_owner_finish,@function",
                 "aura_exec_owner_finish:","pushq %rbp","movq %rsp,%rbp",f"subq ${rounded(cleanup.high,16)},%rsp",
                 *cleanup.lines,"call aura_exec_owner_summary","leave","ret",
                 ".size aura_exec_owner_finish,.-aura_exec_owner_finish",'.section .note.GNU-stack,"",@progbits',""])
    return "\n".join(code).encode("ascii")
