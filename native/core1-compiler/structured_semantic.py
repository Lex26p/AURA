"""Type-check mutable places and specialize statically bound operations in Core1."""
from hashlib import sha256
import json

from frontend import Diagnostic, array, fields, name, require

NUMBERS = {"U32", "U64", "USize"}
SCALARS = (*sorted(NUMBERS), "Bool", "Unit")
ARITHMETIC = {"+", "-", "*", "/", "%", "xor", "shl", "shr", "add.ok", "mul.ok"}
COMPARISONS = {"==", "!=", "<", "<=", ">", ">="}


def key(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def demand(condition, code, detail):
    if not condition:
        raise Diagnostic(code, detail, "semantic", "frontend")


def bindings(rows, *, mut=False):
    seen = set()
    for row in array(rows):
        require(isinstance(row, list) and (len(row) == 2 or mut and len(row) == 3 and row[2] == "mut"),
                "expected a named typed binding")
        symbol = name(row[0])
        require(isinstance(row[1], str), "type name required")
        demand(symbol not in seen, "DuplicateBinding", symbol)
        seen.add(symbol)
    return rows


class Analysis:
    def __init__(self, model, policy, *, selected=None, register=None):
        self.policy = policy
        self.data_model = {"id":"data-model","version":1} in model["project"]["requires"]
        self.scalar_fp = {"id":"scalar-fp","version":1} in model["project"]["requires"]
        self.nominal_generics = {"id":"nominal-generics","version":1} in model["project"]["requires"]
        self.region_model = {"id":"memory-regions","version":1} in model["project"]["requires"]
        self.machine_model = {"id":"system-machine","version":1} in model["project"]["requires"]
        self.execution_model = {"id":"execution-model","version":1} in model["project"]["requires"]
        self.types = {t: {"kind":"scalar", "words":1, "size":8, "align":8, "copy":True} for t in SCALARS}
        self.type_origins = {}
        if self.data_model:
            from data_layout import scalars
            from data_profile import specialization_budget
            self.types = scalars()
            self.instance_limit = specialization_budget()
        else:
            self.instance_limit = 256
        if self.region_model:
            from region_platform import types as platform_types
            self.types.update(platform_types())
        if self.machine_model:
            from machine_profile import types as machine_types
            self.types.update(machine_types())
        if self.execution_model:
            from execution_profile import types as execution_types
            self.types.update(execution_types())
        self.scalar_names = set(self.types)
        self.decls = {}
        if self.scalar_fp:
            from scalar_fp import register as register_scalars
            register_scalars(self)
            self.scalar_names.update(("F32","F64"))
        if self.data_model:
            self.decls["StorageStatus"]={"id":"StorageStatus","variants":[[v,"Unit"] for v in
                                           ("Ready","SizeOverflow","OutOfMemory")]}
        self.funcs = {}
        self.instances = {}
        self.products = {}
        self.working = set()
        self.entry = model["project"]["entry"].split(".")
        require(len(self.entry) == 2, "qualified structured entry required")
        modules = set()
        for module in array(model["modules"]):
            extra = [k for k in ("foreign","startup") if self.machine_model and k in module]
            if self.execution_model:
                extra.extend(k for k in ("atomics","channels","mutexes") if k in module)
            fields(module, "id", "types", "functions", *extra)
            mid = name(module["id"])
            demand(mid not in modules, "DuplicateDefinition", mid)
            modules.add(mid)
            if register is not None and module is selected:
                register(self, module, mid)
            else:
                self.legacy_registration(module, mid)
        if self.machine_model:
            from machine_profile import configure
            configure(self,model)
        if self.execution_model:
            from execution_profile import configure as configure_execution
            try:
                configure_execution(self,model)
            except Diagnostic as exc:
                if exc.code=="NotSend" and isinstance(exc.detail,list) and len(exc.detail)==2:
                    resource,t=exc.detail
                    exc.context={"definition":resource,"operation":"declare-endpoint","type":t,"resource":resource}
                raise
        if self.nominal_generics:
            from nominal_generics import check_templates
            check_templates(self)
        for t,decl in self.decls.items():
            if not decl.get("typeParams"):
                self.layout(t)

    def declaration_name(self, kind, definition):
        if kind == "type":
            require(isinstance(definition, dict), "expected a type declaration")
            tag = "fields" if "fields" in definition else "variants"
            optional = ["layout"] if self.data_model and "layout" in definition else []
            if self.nominal_generics and "typeParams" in definition:
                optional.append("typeParams")
            fields(definition, "id", tag, *optional)
        else:
            require(isinstance(definition, dict), "expected a function")
            optional = ("typeParams","witnessParams","borrows") if self.region_model else ("typeParams","witnessParams")
            fields(definition, "id", "params", "locals", "result", "body", *(k for k in optional if k in definition))
        return name(definition["id"])

    def declaration_content(self, kind, definition):
        if kind == "type":
            tag = "fields" if "fields" in definition else "variants"
            require(bool(bindings(definition[tag])), "empty type declaration")
            return
        bindings(definition["params"], mut=True)
        bindings(definition["locals"])
        array(definition["body"])
        require(isinstance(definition["result"], str), "invalid result type")
        ts = [name(x) for x in array(definition.get("typeParams", []))]
        demand(len(set(ts)) == len(ts), "DuplicateBinding", definition["id"])
        ws = {}
        for w in array(definition.get("witnessParams", [])):
            require(isinstance(w,list) and len(w)==3 and isinstance(w[2],str), "invalid witness signature")
            demand(name(w[0]) not in ws, "DuplicateBinding", w[0])
            ws[w[0]] = w
            require(all(isinstance(t,str) for t in array(w[1])), "invalid witness types")

    def legacy_registration(self, module, mid):
        for decl in array(module["types"]):
            ident = self.declaration_name("type", decl)
            demand(ident not in self.decls and ident not in self.types, "DuplicateDefinition", ident)
            self.declaration_content("type", decl)
            self.decls[ident] = decl
            self.type_origins[ident] = mid+"."+ident
        for f in array(module["functions"]):
            ident = self.declaration_name("function", f)
            demand(ident not in self.funcs, "DuplicateDefinition", ident)
            self.declaration_content("function", f)
            self.funcs[ident] = (mid, f)

    def layout(self, t, active=()):
        if t in self.types:
            return self.types[t]
        demand(t not in active and (self.data_model or len(active)<64), "RecursiveValueLayout", t)
        if self.nominal_generics:
            from nominal_generics import concrete_layout
            desc=concrete_layout(self,t,(*active,t))
            if desc is not None:
                self.types[t]=desc
                return desc
        if self.data_model:
            from data_layout import layout
            if self.region_model:
                from region_semantic import region_layout
                self.types[t] = region_layout(self,t,(*active,t))
            else:
                self.types[t] = layout(self,t,(*active,t))
        elif t.startswith("Vec<") and t.endswith(">"):
            element = t[4:-1]
            demand(self.layout(element, (*active,t))["copy"], "NonCopyVectorElement", element)
            self.types[t] = {"kind":"vec", "element":element, "words":3, "size":24, "align":8, "copy":False}
        else:
            demand(t in self.decls, "UnknownType", t)
            decl = self.decls[t]
            tag = "fields" if "fields" in decl else "variants"
            items = [self.layout(child, (*active,t)) for _,child in decl[tag]]
            copy = all(item["copy"] for item in items)
            demand(tag == "fields" or copy, "OwnedSumPayload", t)
            sizes = [item["words"] for item in items]
            words = sum(sizes) if tag == "fields" else 1 + max(sizes)
            demand(words <= 4096, "LayoutLimit", t)
            desc = {"kind":"record" if tag=="fields" else "sum", tag:decl[tag], "copy":copy,
                    "words":words, "size":words*8, "align":8}
            if tag=="fields":
                offset=0
                desc["offsets"]=[]
                for size in sizes:
                    desc["offsets"].append(offset)
                    offset+=size*8
            else:
                desc.update(tagBytes=8,payloadOffset=8)
            self.types[t] = desc
        return self.types[t]

    def function(self, ident):
        demand(isinstance(ident,str) and ident in self.funcs, "UnknownFunction", ident)
        return self.funcs[ident][1]

    def instance(self, ident, types, witnesses):
        f = self.function(ident)
        formal = f.get("typeParams", [])
        specs = f.get("witnessParams", [])
        demand(len(formal)==len(types) and len(specs)==len(witnesses), "SpecializationArity", ident)
        env = dict(zip(formal,types))

        def sub(t):
            require(isinstance(t,str), "expected a type")
            if self.nominal_generics:
                from nominal_generics import substitute
                return substitute(t,env)
            if self.data_model:
                from data_layout import substitute_type
                return substitute_type(t,env,self.region_model)
            if t.startswith("Vec<") and t.endswith(">"):
                return "Vec<"+sub(t[4:-1])+">"
            return env.get(t,t)

        for t in types:
            self.layout(t)
        for (_, args, result), target in zip(specs,witnesses):
            sig = self.function(target)
            demand(not sig.get("typeParams") and not sig.get("witnessParams") and
                   sig["result"]==sub(result) and all(len(p)==2 for p in sig["params"]) and
                   [p[1] for p in sig["params"]]==list(map(sub,args)), "WitnessSignature", target)
        instance = ident
        if types or witnesses:
            signature = [ident,types,witnesses]
            fingerprint=sha256(key(signature).encode()).hexdigest()
            instance="inst_"+(fingerprint if self.data_model else fingerprint[:24])
            if self.data_model and instance in self.instances:
                demand(self.instances[instance]==signature, "ConflictingSpecialization", ident)
            demand(instance not in self.funcs and
                   (self.instance_limit is None or len(self.instances)<self.instance_limit or self.instances.get(instance)==signature),
                   "SpecializationLimit", ident)
            self.instances[instance] = signature
        def bind(rows):
            return [[p[0],sub(p[1]),*p[2:]] for p in rows]
        params, locals_, result = bind(f["params"]), bind(f["locals"]), sub(f["result"])
        if instance not in self.products and instance not in self.working:
            demand(self.data_model or len(self.working)<96, "SpecializationDepth", ident)
            self.working.add(instance)
            if self.execution_model:
                from execution_profile import ExecutionBody
                body_checker = ExecutionBody
            elif self.machine_model:
                from machine_profile import MachineBody
                body_checker = MachineBody
            elif self.region_model:
                from region_semantic import RegionBody
                body_checker = RegionBody
            elif self.data_model:
                from data_ownership import OwnedBody
                body_checker = OwnedBody
            else:
                body_checker = Body
            from consistency_semantic import recording
            checker = recording(body_checker)(self, params, locals_, result, sub, {w[0]:v for w,v in zip(specs,witnesses)})
            definition=self.funcs[ident][0]+"."+ident
            checker.begin_capture(definition,instance,f["body"])
            if self.region_model:
                checker.bind_contract(f)
            body, returns = checker.block(f["body"])
            if self.region_model:
                from region_pending import check_pending
                check_pending(self,f["body"],checker.release_fact)
            body=checker.admitted_body(body)
            demand(returns, "MissingReturn", ident)
            self.products[instance] = {"id":instance,"params":params,"result":result,"locals":locals_,
                                       "body":body,"exprTypes":checker.annotations,"definition":definition,
                                       "operations":checker.operations(body),"lifetimeBasis":getattr(checker,"basis",None)}
            if self.data_model:
                self.products[instance]["placeForms"]=checker.place_forms
            self.working.remove(instance)
        return instance,params,result

    def run(self):
        mid, entry = self.entry
        f = self.function(entry)
        demand(self.funcs[entry][0]==mid and not f["params"] and f["result"] in ("Unit","U64","U32"),
               "InvalidEntry", self.entry)
        for ident,(owner,func) in self.funcs.items():
            formals=set(func.get("typeParams",[]))
            demand(not formals.intersection((*self.scalar_names,*self.decls)), "ShadowedType", ident)
            for t in (func["result"],*(p[1] for p in [*func["params"],*func["locals"]]),
                      *(t for _,args,result in func.get("witnessParams",[]) for t in [*args,result])):
                if self.nominal_generics and formals:
                    from nominal_generics import validate
                    validate(self,t,formals)
                    continue
                if self.region_model and not formals:
                    try:
                        self.layout(t)
                    except Diagnostic as exc:
                        exc.context={"definition":owner+"."+ident,"operation":"signature-or-local","type":t}
                        raise
                    continue
                if self.data_model:
                    from data_layout import leaf_type
                    t=leaf_type(t,self.region_model)
                else:
                    while t.startswith("Vec<") and t.endswith(">"):
                        t=t[4:-1]
                if t not in formals and t not in self.decls and t not in self.scalar_names:
                    exc=Diagnostic("UnknownType",t,"semantic","frontend")
                    exc.context={"definition":owner+"."+ident,"operation":"signature-or-local","type":t}
                    raise exc
            if not func.get("typeParams") and not func.get("witnessParams"):
                self.instance(ident,[],[])
        machine = {"machineModel":1,"startup":self.startup,"foreign":self.foreign} if self.machine_model else {}
        result = {**machine,**({"regionModel":1} if self.region_model else {}), **({"dataModel":1} if self.data_model else {}),"format":"AURA.Core1.StructuredPlan/2","entry":entry,"types":self.types,
                "functions":list(self.products.values()),"specializations":self.instances}
        if self.execution_model:
            from execution_profile import finish
            finish(self,result)
        if self.scalar_fp:
            result["scalarFP"]=1
        if self.nominal_generics:
            result["nominalGenerics"]=1
        from consistency_semantic import complete
        complete(self,result)
        return result


class Body:
    def __init__(self, program, params, locals_, result, substitute, witnesses):
        self.p = program
        self.sub = substitute
        self.witnesses = witnesses
        self.vars = {}
        self.result = result
        self.annotations = {}
        demand(program.layout(result)["copy"] or getattr(program,"data_model",False), "OwnerEscape", result)
        for param in params:
            demand(len(param)==3 or program.layout(param[1])["copy"] or getattr(program,"data_model",False), "OwnerCopy", param[0])
        for ident,t,*_ in [*params,*locals_]:
            demand(ident not in self.vars, "DuplicateBinding", ident)
            program.layout(t)
            self.vars[ident] = t

    def place(self, path):
        require(isinstance(path,str), "assignable place required")
        root,*parts = path.split(".")
        demand(root in self.vars, "UnknownLocal", root)
        t = self.vars[root]
        for field in parts:
            t = self.member(t,field,"fields")
        return t

    def member(self,t,member,kind):
        name(member)
        layout=self.p.layout(t)
        demand(layout.get("intrinsic")!="bank","OpaqueBank",t)
        m = dict(layout.get(kind,[]))
        demand(member in m, "UnknownMember", [t,member])
        return m[member]

    def check_borrow(self,arg,borrowed):
        demand(all(arg!=v and not arg.startswith(v+".") and not v.startswith(arg+".") for v in borrowed),
               "BorrowConflict", arg)
        borrowed.add(arg)

    def expression(self,raw,expected=None):
        if type(raw) is bool:
            value,t = raw,"Bool"
        elif type(raw) is int:
            require(0<=raw<1<<64, "literal exceeds U64")
            value,t = raw,"U64"
        elif isinstance(raw,str):
            value,t = raw,self.place(raw)
            demand(self.p.layout(t)["copy"], "OwnerCopy", raw)
        else:
            require(isinstance(raw,list) and raw and isinstance(raw[0],str), "expected an expression")
            value,t = self.operator(raw[0],raw[1:])
        if expected is not None:
            demand(t==expected, "StructuredTypeMismatch", [expected,t,raw])
        self.annotations[key(value)] = t
        return value,t

    def expr(self,raw,expected):
        return self.expression(raw,expected)[0]

    def vector(self,path):
        t=self.place(path)
        layout=self.p.layout(t)
        demand(layout["kind"]=="vec", "ExpectedVector", path)
        return layout["element"]

    def operator(self,op,args):
        if op in ("apply","call","wcall"):
            n=3 if op=="apply" else 1
            require(len(args)>=n, "invalid call")
            target=args[0]
            if op=="wcall":
                demand(isinstance(target,str) and target in self.witnesses, "UnknownWitness", target)
                target=self.witnesses[target]
            ts,ws=(list(map(self.sub,array(args[1]))),array(args[2])) if op=="apply" else ([],[])
            target,params,result=self.p.instance(target,ts,ws)
            demand(self.p.policy.edge(len(params),len(args)-n,len(params)==len(args)-n), "CallArity", target)
            actual=[]
            borrowed=set()
            for p,arg in zip(params,args[n:]):
                if len(p)==3:
                    demand(self.place(arg)==p[1], "BorrowType", arg)
                    self.check_borrow(arg,borrowed)
                    actual.append(arg)
                else:
                    actual.append(self.expr(arg,p[1]))
            return ["call",target,*actual],result
        if op in ARITHMETIC|COMPARISONS|{"and","or"}:
            require(len(args)==2,"binary operation arity")
            a,t=self.expression(args[0])
            b=self.expr(args[1],t)
            allowed = t=="Bool" if op in ("and","or") else t in NUMBERS or (t=="Bool" and op in ("==","!="))
            demand(allowed, "InvalidOperand", [op,t])
            return [op,a,b],"Bool" if op in COMPARISONS|{"and","or","mul.ok","add.ok"} else t
        if op=="not" and len(args)==1:
            return [op,self.expr(args[0],"Bool")],"Bool"
        if op=="as" and len(args)==2:
            dest=self.sub(args[0])
            v,t=self.expression(args[1])
            demand(t in NUMBERS and (dest in ("USize","U64") or dest=="U32" and
                   (t=="U32" or type(v) is int and v<1<<32)), "InvalidConversion", [t,dest])
            return [op,dest,v],dest
        if op=="record" and args:
            t=self.sub(args[0])
            layout=self.p.layout(t)
            demand(layout.get("intrinsic")!="bank","OpaqueBank",t)
            demand(layout["kind"]=="record" and (layout["copy"] or getattr(self.p,"data_model",False)), "OwnerCopy",t)
            require(len(args)==1+len(layout["fields"]), "record arity")
            return [op,t,*[self.expr(v,ft) for (_,ft),v in zip(layout["fields"],args[1:])]],t
        if op=="field" and len(args)==2:
            v,t=self.expression(args[0])
            return [op,v,args[1]], self.member(t,args[1],"fields")
        if op=="variant" and len(args) in (2,3):
            t=self.sub(args[0])
            ft=self.member(t,args[1],"variants")
            if len(args)==2:
                demand(ft=="Unit", "MissingPayload", args[1])
            return [op,t,args[1],*([self.expr(args[2],ft)] if len(args)==3 else [])],t
        if op in ("is","payload") and len(args)==2:
            v,t=self.expression(args[0])
            ft=self.member(t,args[1],"variants")
            return [op,v,args[1]], "Bool" if op=="is" else ft
        if op in ("len","get","reserve") and len(args)==(1 if op=="len" else 2):
            elt=self.vector(args[0])
            return [op,args[0],*([self.expr(args[1],"USize")] if len(args)==2 else [])], {"len":"USize","get":elt,"reserve":"Bool"}[op]
        if op in ("eof","read") and not args:
            return [op], "U64" if op=="read" else "Bool"
        raise Diagnostic("UnknownStructuredOperation",[op,len(args)])

    def block(self,rows):
        result=[]
        returns=False
        for row in array(rows):
            require(isinstance(row,list) and row and isinstance(row[0],str), "expected statement")
            op,*args=row
            if op=="return" and len(args)<=1:
                demand(bool(args) or self.result=="Unit", "MissingResult", self.result)
                result.append([op,*([self.expr(args[0],self.result)] if args else [])])
                returns=True
            elif op=="set" and len(args)==2:
                t=self.place(args[0])
                demand(self.p.layout(t)["copy"],"OwnerCopy",args[0])
                result.append([op,args[0],self.expr(args[1],t)])
            elif op in ("put","push","pop") and len(args)=={"put":3,"push":2,"pop":1}[op]:
                t=self.vector(args[0])
                result.append([op,args[0],*([self.expr(args[1],"USize")] if op=="put" else []),
                               *([self.expr(args[-1],t)] if op!="pop" else [])])
            elif op in ("if","while") and len(args)==(3 if op=="if" else 2):
                cond=self.expr(args[0],"Bool")
                demand(self.p.policy.edge(1,1,True),"RejectedCondition",op)
                yes,yr=self.block(args[1])
                if op=="if":
                    no,nr=self.block(args[2])
                    returns=returns or yr and nr
                    result.append([op,cond,yes,no])
                else:
                    result.append([op,cond,yes])
            elif op in ("write","do") and len(args)==1:
                v,t=self.expression(args[0])
                demand(op=="do" or t=="U64", "StructuredTypeMismatch", [op,t])
                result.append([op,v])
            else:
                raise Diagnostic("UnknownStructuredStatement", [op,len(args)])
        return result,returns
