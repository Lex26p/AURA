"""Recursive transport rights and lexical synchronization in execution-model/1."""
from data_layout import describe
from data_ownership import is_place, overlaps, place_path
from frontend import array, fields, name, require
from structured_semantic import demand
from execution_ownership_backend import ExecutionOwnedFunction, assembly, symbols


def types():
    return {"TransferOwner":describe("transferOwner",8,8,False)}


def transferable(program,t,shared=False):
    d=program.layout(t)
    if d.get("borrowed"):
        return False
    kind=d["kind"]
    if kind in ("scalar","abi-value"):
        return True
    if kind=="transferOwner":
        return not shared
    if kind in ("array","vec"):
        return transferable(program,d["element"],shared)
    if kind in ("record","sum"):
        return all(transferable(program,child,shared) for _,child in d.get("fields",d.get("variants",[])))
    # Includes mappings, file owners, R13 obligations, machine handles and raw pointers.
    return False


def configure(program,model):
    for table,field in [("execution_channels","channels"),("execution_mutexes","mutexes")]:
        result={}
        for module in model["modules"]:
            for dec in array(module.get(field,[])):
                fields(dec,"id","value")
                key=module["id"]+"."+name(dec["id"])
                require(isinstance(dec["value"],str),"expected channel or mutex value type")
                demand(key not in result,"DuplicateDefinition",key)
                demand(transferable(program,dec["value"]),"NotSend",[key,dec["value"]])
                result[key]=dec["value"]
        setattr(program,table,result)
    demand(not (program.execution_channels.keys() & program.execution_mutexes.keys()),"DuplicateDefinition","execution endpoint")


GUARDS={"with.lock","with.tryLock","with.read"}
TRANSFERS={"channel.send","channel.receive"}
STATUS_OPS={"channel.open","channel.close","channel.finish"}
LEAF_OPS={"resource.acquire","resource.release","resource.retry","resource.park","resource.collect",
          "resource.id","resource.ticket","resource.live","resource.parked","resource.released"}
PURE={"get","at","member","field","len","capacity","is","payload","as","narrow","extend",
      "eq","ne","lt","le","gt","ge","add","sub","mul","div","mod","and","or","not","xor",
      "+","-","*","/","%","&","|","^","~","==","!=","<","<=",">",">=","<<",">>","int","bit.and","bit.or","bit.xor","shl","shr","unit","lit","cast","same","sizeof","alignof"}


def guarded_calls(program,tree,checked=None):
    """Check reachable calls as well as literal operations. Guards cannot survive suspension."""
    if not isinstance(tree,list) or not tree:
        return
    checked=set() if checked is None else checked
    if isinstance(tree[0],str):
        op=tree[0]
        demand(op not in GUARDS,"NestedLock",op)
        demand(op not in ("with.loan","loan","loan.raw"),"GuardLoanEscape",op)
        demand(not (op.startswith(("workers.","await","async.","task.await","fn.call","foreign.","raw.","ffi."))
                    or op in ("read","eof","group.wait","wcall","witness.call","call.witness","call.indirect","apply","invoke")),
               "WaitWithGuard",op)
        if op=="call" and len(tree)>1 and isinstance(tree[1],str) and tree[1] in program.funcs:
            fn=tree[1]
            demand(not program.layout(program.function(fn)["result"]).get("borrowed"),"GuardLoanEscape",fn)
            if fn not in checked:
                checked.add(fn)
                guarded_calls(program,program.function(fn)["body"],checked)
    for arg in tree:
        if isinstance(arg,list):
            guarded_calls(program,arg,checked)


def mentions(tree,alias):
    if isinstance(tree,str):
        return tree==alias or tree.startswith(alias+".")
    return isinstance(tree,list) and any(mentions(v,alias) for v in tree)


def check_shared(tree,alias):
    """Only ordinary reads and projections of this alias can occur in shared scope."""
    if not isinstance(tree,list) or not tree or not mentions(tree,alias):
        return
    op=tree[0]
    if isinstance(op,str):
        if op in ("return","write","do","if","while","match"):
            pass
        elif op=="set":
            demand(not mentions(tree[1],alias),"SharedWrite",alias)
        else:
            demand(op in PURE,"SharedWrite",[op,alias])
    for child in tree:
        if isinstance(child,list):
            check_shared(child,alias)


class ExecutionOwnedBody:
    def typed_endpoint(self,table,key):
        demand(isinstance(key,str) and key in table,"UnknownEndpoint",key)
        return table[key]

    def call_effects(self,expr):
        effects=super().call_effects(expr)
        if isinstance(expr,list) and len(expr)==2 and expr[0] in ("resource.release","resource.retry","resource.park") and is_place(expr[1]):
            effects.append(place_path(expr[1]))
        return effects

    def operator(self,op,args):
        if op in STATUS_OPS:
            require(len(args)==(2 if op=="channel.open" else 1),"channel arity")
            self.typed_endpoint(self.p.execution_channels,args[0])
            operands=[self.expr(args[1],"USize")] if len(args)==2 else []
            return [op,args[0],*operands],"U64"
        if op in LEAF_OPS:
            if op=="resource.acquire":
                require(len(args)==2,"resource.acquire requires key and refusal flag")
                return [op,self.expr(args[0],"U64"),self.expr(args[1],"Bool")],"TransferOwner"
            if op=="resource.collect":
                require(len(args)==1,"resource.collect requires a key")
                return [op,self.expr(args[0],"U64")],"TransferOwner"
            if op in ("resource.live","resource.parked","resource.released"):
                require(not args,"counter has no operands")
            else:
                require(len(args)==1,"resource operation requires an owner")
                demand(self.place(args[0])=="TransferOwner","ExpectedTransferOwner",args[0])
            return [op,*args],"U64"
        if op in ("mutex.release","mutex.get","mutex.set"):
            demand(False,"MissingGuard",op)
        return super().operator(op,args)

    def transfer_branch(self,op,args):
        require(len(args)==5,"channel transfer requires endpoint, place, status and two branches")
        endpoint,place,status,yes,no=args
        t=self.typed_endpoint(self.p.execution_channels,endpoint)
        demand(self.place(status)=="U64" and isinstance(status,str),"InvalidTransferStatus",status)
        demand(isinstance(place,str),"TransferPlace",place)
        # The status write must never overlap payload bytes, even on refused operations.
        demand(not overlaps(place_path(place),place_path(status)),"BorrowConflict",place)
        actual=self.place(place) if op=="channel.send" else self.raw_type(place)
        demand(transferable(self.p,actual),"NotSend",actual)
        demand(actual==t,"ChannelTypeMismatch",[actual,t])
        if op=="channel.receive":
            demand(not any(overlaps(place_path(place),p) for p in self.borrowed),"BorrowConflict",place)
            for facts in self.bindings.values():
                demand(not any(overlaps(place_path(place),f.origin) for f in facts),"ActiveRegionLoan",place)
        before=set(self.dead)
        if op=="channel.receive":
            self.initialize(place)
        elif not self.p.layout(t)["copy"]:
            self.consume(place)
        accepted=self.branch(yes,self.dead)
        refused=self.branch(no,before)
        self.join([accepted,refused])
        return [op,endpoint,place,status,accepted[0],refused[0]],accepted[1] and refused[1]

    def guard(self,op,args):
        require(len(args)==(4 if op=="with.tryLock" else 3),"guard requires endpoint, alias and body")
        endpoint,alias,body,*fallback=args
        t=self.typed_endpoint(self.p.execution_mutexes,endpoint)
        alias=name(alias)
        demand(alias not in self.vars,"DuplicateBinding",alias)
        guarded_calls(self.p,body)
        if op=="with.read":
            demand(transferable(self.p,t,shared=True),"NotSync",t)
            check_shared(body,alias)
        before=set(self.dead)
        self.vars[alias]=t
        self.aliases.add(alias)
        try:
            success=self.branch(body,before)
            demand(not any(path[0]==alias for path in success[2]),"IncompleteBorrow",alias)
        finally:
            del self.vars[alias]
            self.aliases.remove(alias)
        if fallback:
            refused=self.branch(fallback[0],before)
            self.join([success,refused])
            return [op,endpoint,alias,success[0],refused[0]],success[1] and refused[1]
        return [op,endpoint,alias,success[0]],success[1]

    def block(self,rows):
        checked=[]
        terminated=False
        for row in array(rows):
            require(isinstance(row,list) and row and isinstance(row[0],str),"expected statement")
            op,*args=row
            if op in TRANSFERS or op in GUARDS:
                outer=getattr(self,"pointer_branches",None)
                exits=[]
                self.pointer_branches={"entry":None,"exits":exits,"loop":False}
                try:
                    item,done=(self.transfer_branch(op,args) if op in TRANSFERS else self.guard(op,args))
                finally:
                    if outer is None:
                        del self.pointer_branches
                    else:
                        self.pointer_branches=outer
                self.join_pointers(exits)
            else:
                items,done=super().block([row])
                item=items[0]
            checked.append(item)
            terminated=terminated or done
        return checked,terminated
