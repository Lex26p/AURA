"""Encode the checked system SIR into the same W5 carrier as R6."""
from functools import partial

from allocation_carrier import operations
from carrier import c
from slice_carrier import word
import task_carrier as tasks

HOST_SOURCES=("task_carrier.py","allocation_carrier.py","slice_carrier.py",
              "task_link.py","allocation_link.py","system_carrier.py","system_link.py","system_ffi.py",
              "system_freestanding.py")


def foreign_names(system):
    return {decl["symbol"]:"foreign"+str(i) for i,decl in enumerate(system["imports"])}


def bindings(system):
    return {**tasks.BINDINGS,"system":"aura_r7","sysLocal":"aura_r7_local","sysFault":"aura_r7_fault",
            **{name:"aura_r7_"+name for name in foreign_names(system).values()}}


def interface(name,capacities,system,local_words):
    mod=tasks.interface(name,capacities)
    def stub(key,count):
        params=[c.param("a"+str(i),"U32") for i in range(count)]
        return c.linear(key,params,"U32",[],c.ret(word(0)))
    definitions=[stub("system",6),stub("sysFault",1)]
    data={"array":local_words,"element":"U32"}
    params=[c.param("base",c.ref("write","r",data)),c.param("bytes","U32"),
            c.param("align","U32"),c.param("space","U32")]
    definitions.append(c.linear("sysLocal",params,"U32",[],c.ret(word(0)),regions=["r"],
                                effects=[c.eff("Read","r"),c.eff("Write","r")]))
    foreign=foreign_names(system)
    for decl in system["imports"]:
        definitions.append(stub(foreign[decl["symbol"]],len(decl["params"])))
    extra=c.mod(name,definitions,exports=[d["id"] for d in definitions])
    for field in ("definitions","exports"):
        mod[field].extend(extra[field])
    return mod


class SystemFunction(tasks.TaskFunction):
    def __init__(self,*args,foreign,local_words):
        super().__init__(*args)
        self.foreign=foreign
        self.local_words=local_words
        self.system_results={}

    def save_scope(self):
        return super().save_scope(),self.system_results.copy()

    def restore_scope(self,scope):
        super().restore_scope(scope[0])
        self.system_results=scope[1]

    def native(self,opcode,args=()):
        words=[word(opcode),*(self.arg(x) for x in args)]
        if len(words)>6:
            raise ValueError("checked platform operation exceeds bridge arity")
        return self.invoke(self.bridge+".system",words+[word(0)]*(6-len(words)))

    def require_ok(self,status):
        normal,bad=self.key(),self.key()
        test=self.node("u32.eq",status,word(0))
        self.finish(c.n(self.key(),"condbr",test,c.edge(normal),c.edge(bad)))
        self.begin(bad)
        self.invoke(self.bridge+".sysFault",[status])
        # The trusted system fault binding is noreturn. This back edge also
        # makes the carrier well typed for every application result type.
        self.finish(c.br(self.key(),bad))
        self.begin(normal)

    def local_region(self,op):
        backing={"array":self.local_words,"element":"U32"}
        place=self.node("stack.place",backing)
        data=[word(0)]*self.local_words
        if "value" in op:
            data[0]=self.arg(op["value"])
        self.node("ref.store",place,self.node("array.make",backing,data))
        ref=self.node("borrow.write",place)
        space=4 if op.get("space")=="external" else 1
        handle=self.invoke(self.bridge+".sysLocal",[ref,word(op["bytes"]),word(op["alignment"]),word(space)],
                           [("r","r5Local")])
        self.node("borrow.end",ref)
        self.require_ok(self.native(0))
        self.store(op["id"],handle)

    def emit_operation(self,op):
        tag=op["op"]
        key=op.get("id")
        if tag=="sys.local":
            self.local_region(op)
        elif tag in ("sys.ffi","sys.native"):
            if tag=="sys.native":
                value=self.native(op["code"],op["args"])
            else:
                target=self.foreign[op["symbol"]]
                value=self.invoke(self.bridge+"."+target,[self.arg(x) for x in op["args"]])
            if op.get("captureResult"):
                self.system_results[key]=(value,self.native(0),self.native(1))
            elif op.get("check",True):
                self.require_ok(self.native(0))
            self.put(key,op["type"],value)
        elif tag=="sys.project":
            value,status,err=self.system_results[op["source"]]
            if op["field"]=="ok":
                self.store(key,self.bit(self.node("u32.eq",status,word(0))),"U8")
            elif op["field"]=="errno":
                self.store(key,err)
            elif op["field"]=="status":
                self.store(key,status)
            else:
                self.require_ok(status)
                self.put(key,op["type"],value)
        elif tag=="sys.isNull":
            self.store(key,self.bit(self.node("u32.eq",self.arg(op["source"]),word(0))),"U8")
        else:
            super().emit_operation(op)


def encode(model,plan):
    system=plan["system"]
    sizes=[(op["bytes"]+3)//4 for fn in plan["functions"] for op in operations(fn) if op["op"]=="sys.local"]
    local_words=max([1,*sizes])
    emitter=partial(SystemFunction,foreign=foreign_names(system),local_words=local_words)
    make_interface=partial(interface,system=system,local_words=local_words)
    roots={e["function"] for e in [*system["exports"],*system["handlers"]]}
    return tasks.encode(model,plan,function_type=emitter,make_interface=make_interface,extra_roots=roots)
