"""Bind rank-1 declarations and type-check every body before building instances."""
import hashlib
import json

from frontend import Diagnostic
from generic_frontend import inspect
from generic_wire import GENERIC, TERM_NODES, Engine

COPY = {"interface": "traits.Copy", "version": 1}
SCALARS = ("U8", "U32")


def fail(code, detail):
    raise Diagnostic(code, detail, *GENERIC)


def digest(domain, value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(b"aura:core1:" + domain.encode() + b":1\0" + data).hexdigest()


def module_of(qualified):
    return qualified.split(".")[0]


def variable(term):
    return isinstance(term, tuple) and term[0] == "param"


def nominal(term):
    return isinstance(term, tuple) and term[0] == "sum"


def show(term):
    if variable(term):
        return {"param": term[2]}
    if nominal(term):
        return {"sum":term[1], "version":term[2], **({"args":[show(t) for t in term[3]]} if term[3] else {})}
    return term


def unique(items, code, detail):
    if len(items) != len(set(items)):
        fail(code, detail)


class Program:
    read_structure = staticmethod(inspect)

    def __init__(self, model, image):
        self.read_structure(model)
        self.project = model["project"]["id"]
        self.entry = model["project"]["entry"]
        self.engine = Engine(image)
        self.mods = {}
        self.types, self.functions, self.interfaces = {}, {}, {}
        for mod in model["modules"]:
            mid = mod["id"]
            if mid in self.mods:
                fail("DuplicateDefinition", mid)
            self.mods[mid] = mod
            for category, table in (("types",self.types),("functions",self.functions),("interfaces",self.interfaces)):
                for d in mod.get(category, []):
                    qid = mid + "." + d["id"]
                    if qid in table or d.get("version",1) == 0:
                        fail("DuplicateDefinition", qid)
                    table[qid] = d
        self.visible = self.import_closures()
        for qid,d in sorted(self.interfaces.items()):
            if {"interface":qid,"version":d["version"]} != COPY:
                fail("UnknownConstraint", qid)
        self.params, self.requirements = {}, {}
        # Separate namespaces for functions and types even when local names match.
        for kind,table in (("type",self.types),("function",self.functions)):
            for qid,d in sorted(table.items()):
                key = (kind,qid)
                names = [p["id"] for p in d.get("typeParams", [])]
                unique(names, "DuplicateDefinition", qid)
                self.params[key] = [("param",key,n) for n in names]
                for var,p in zip(self.params[key], d.get("typeParams",[])):
                    if p["kind"] != "type":
                        fail("UnknownParameterKind", {"definition":qid,"parameter":p["id"]})
                    refs = p["requires"]
                    for ref in refs:
                        self.constraint(ref, module_of(qid))
                    unique([(r["interface"],r["version"]) for r in refs],"DuplicateConstraint",qid)
                    self.requirements[var] = refs
        self.variants = {}
        for qid,d in sorted(self.types.items()):
            if not d["variants"]:
                fail("EmptySum", qid)
            vs = {}
            for v in d["variants"]:
                if v["id"] in vs:
                    fail("DuplicateDefinition", qid+"."+v["id"])
                vs[v["id"]] = self.term(v["payload"], ("type",qid), unit=True)
            self.variants[qid] = vs
        self.signatures = {}
        for qid,d in sorted(self.functions.items()):
            if len(d["params"]) > 1:
                fail("ResourceLimit", {"definition":qid,"limit":1,"budgetKind":"valueParameters"})
            key = ("function",qid)
            params = [(p["id"],self.signature_type(p["type"],key)) for p in d["params"]]
            self.signatures[qid] = params,self.signature_type(d["result"],key)
        self.witnesses = self.bind_witnesses()
        self.bodies = {qid:self.check_body(qid) for qid in sorted(self.functions)}
        if (self.entry not in self.functions or self.params.get(("function",self.entry))
                or self.signatures[self.entry] != ([], "U8")):
            fail("InvalidEntry", self.entry)

    def signature_type(self, raw, key):
        return self.term(raw,key)

    def check_body(self, qid):
        return Body(self,qid).check()

    def access(self, qid, mid):
        if module_of(qid) not in self.visible[mid]:
            fail("InaccessibleDefinition", {"module":mid,"definition":qid})

    def import_closures(self):
        # Memoize finished subgraphs; only an edge into the open path is a cycle.
        closures = {}
        for mid in sorted(self.mods):
            if mid in closures:
                continue
            path,active = [mid],{mid}
            edges = [iter(sorted(self.mods[mid].get("imports",[])))]
            while path:
                owner = path[-1]
                target = next(edges[-1],None)
                if target is None:
                    imports = self.mods[owner].get("imports",[])
                    unique(imports,"DuplicateImport",owner)
                    visible = {owner}
                    for target in imports:
                        visible.update(closures[target])
                    closures[owner] = sorted(visible)
                    path.pop()
                    active.remove(owner)
                    edges.pop()
                elif target in active:
                    fail("ModuleCycle", {"chain":[*path[path.index(target):],target]})
                elif target not in self.mods:
                    fail("UnknownModule", {"module":owner,"import":target})
                elif target not in closures:
                    path.append(target)
                    active.add(target)
                    edges.append(iter(sorted(self.mods[target].get("imports",[]))))
        return closures

    def substitute(self, term, env, detail):
        if env and contains_variable(term):
            return self.engine.substitute(term, env, detail)
        return term

    def constraint(self, ref, mid):
        if ref != COPY or ref["interface"] not in self.interfaces:
            fail("UnknownConstraint", ref)
        self.access(ref["interface"],mid)

    def term(self, raw, scope, unit=False):
        # Use the native type-frame budget before recursively encoded terms
        # enter any operation. Deep input must yield a diagnostic, independent
        # of Python's call stack.
        pending,order = [raw],[]
        while pending:
            part = pending.pop()
            order.append(part)
            if len(order)>TERM_NODES:
                fail("ResourceLimit",{"definition":scope[1],"budgetKind":"typeTermNodes","limit":TERM_NODES})
            if isinstance(part,dict):
                pending.extend(reversed(part.get("args",[])))
        terms = {}
        for part in reversed(order):
            if isinstance(part,str):
                if part not in SCALARS and not (unit and part is raw and part=="Unit"):
                    fail("UnknownType",{"definition":scope[1],"type":part})
                t = part
            elif "param" in part:
                t = ("param",scope,part["param"])
                if t not in self.params.get(scope,()):
                    fail("UnknownType",{"definition":scope[1],"parameter":part["param"]})
            else:
                qid,version = part["sum"],part["version"]
                if qid not in self.types:
                    fail("UnknownType",{"definition":scope[1],"type":part})
                self.access(qid,module_of(scope[1]))
                if version!=self.types[qid]["version"]:
                    fail("TypeVersionMismatch",{"definition":scope[1],"type":part})
                args = tuple(terms[id(a)] for a in part.get("args",[]))
                params = self.params["type",qid]
                self.engine.arity(len(args),len(params),{"definition":qid,"typeArgs":part.get("args",[])})
                self.entails(params,args,scope[1])
                t = ("sum",qid,version,args)
            terms[id(part)] = t
        return terms[id(raw)]

    def entails(self, params, args, owner):
        for var,arg in zip(params,args):
            for req in self.requirements[var]:
                if variable(arg):
                    self.engine.copy(req,self.requirements[arg],{"definition":owner,"type":show(arg),"requires":req})
                # A concrete argument needs a witness selected in the pinned closure
                # at the instance boundary. Abstract nominal sums never implement Copy.
                elif nominal(arg) and contains_variable(arg):
                    self.engine.copy(req,[],{"definition":owner,"type":show(arg),"requires":req})

    def bind_witnesses(self):
        rows = []
        for mid,mod in sorted(self.mods.items()):
            seen = set()
            for w in sorted(mod.get("witnesses", []),key=lambda r:r["id"]):
                qid = mid+"."+w["id"]
                if qid in seen or w["version"] == 0:
                    fail("DuplicateDefinition", qid)
                seen.add(qid)
                ref = w["interface"]
                self.constraint(ref,mid)
                typ = self.term(w["type"],("witness",qid))
                owner = module_of(typ[1]) if nominal(typ) else "$scalar"
                if mid not in (module_of(ref["interface"]),owner):
                    fail("OrphanWitness", {"definition":qid,"type":show(typ),"interface":ref})
                if typ not in SCALARS:
                    fail("InvalidConstraintWitness", {"definition":qid,"type":show(typ),"interface":ref})
                rows.append({"id":qid+"@"+str(w["version"]), "owner":mid, "interface":ref,
                             "interfaceOwner":module_of(ref["interface"]),"type":show(typ),"typeOwner":owner})
        return rows


def contains_variable(t):
    pending = [t]
    while pending:
        term = pending.pop()
        if variable(term):
            return True
        if nominal(term):
            pending.extend(term[3])
    return False


class Body:
    def __init__(self, program, qid):
        self.p, self.qid = program,qid
        self.key = ("function",qid)
        self.values = dict(program.signatures[qid][0])
        self.moved = set()
        self.detail = {"definition":qid}

    def same(self, a, b, code="TypeArgumentMismatch"):
        self.p.engine.equal(a,b,code,{**self.detail,"actual":show(a),"expected":show(b)})

    def value(self, name, consume=False):
        if name not in self.values:
            fail("UnknownValue",{**self.detail,"value":name})
        if name in self.moved:
            fail("UseAfterMove",{**self.detail,"value":name})
        typ = self.values[name]
        if consume and typ not in SCALARS:
            self.moved.add(name)
        return typ

    def scalar(self, t, n=None):
        if t not in SCALARS or (n is not None and t=="U8" and n>255):
            fail("TypeArgumentMismatch", {**self.detail,"type":show(t),"literal":n})

    def term(self, raw):
        return self.p.term(raw,self.key)

    def call(self, op):
        qid = op["function"]
        if qid not in self.p.functions:
            fail("UnknownFunction", {**self.detail,"callee":qid})
        self.p.access(qid,module_of(self.qid))
        if module_of(qid)!=module_of(self.qid) and not self.p.functions[qid]["public"]:
            fail("InaccessibleDefinition",{**self.detail,"callee":qid})
        params = self.p.params["function",qid]
        formal, result = self.p.signatures[qid]
        if bool(formal) != (op["arg"] is not None):
            fail("CallSignatureMismatch", self.detail)
        actual = self.value(op["arg"],consume=True) if formal else None
        if "typeArgs" in op:
            args = tuple(self.term(t) for t in op["typeArgs"])
            self.p.engine.arity(len(args),len(params),self.detail)
        elif params:
            args = tuple(self.p.engine.infer(formal[0][1] if formal else None,actual,params,
                                             {**self.detail,"callee":qid}))
        else:
            args = ()
        env = dict(zip(params,args))
        if formal:
            self.same(actual,self.p.substitute(formal[0][1],env,self.detail))
        self.p.entails(params,args,self.qid)
        op["typeArgs"] = args
        return self.p.substitute(result,env,self.detail)

    def check(self):
        rows = []
        fn = self.p.functions[self.qid]
        for source in fn["ops"]:
            op = dict(source)
            self.detail = {"definition":self.qid,"operation":op["id"]}
            if op["id"] in self.values:
                fail("DuplicateDefinition", self.detail)
            kind = op["op"]
            if kind=="call":
                result = self.call(op)
            elif kind=="copy":
                result = self.value(op["value"])
                if variable(result):
                    self.p.engine.copy(COPY,self.p.requirements[result],self.detail)
                else:
                    self.p.constraint(COPY,module_of(self.qid))
                    # A scalar will need an explicit witness when concretized.
                    if result not in SCALARS:
                        fail("OperationRequiresConstraint",self.detail)
            else:
                typ = op["type"] = self.term(op["type"])
                result = typ
                if kind=="const":
                    self.scalar(typ,op["value"])
                elif kind=="add":
                    self.scalar(typ,op["overflow"])
                    self.same(self.value(op["left"]),typ)
                    self.same(self.value(op["right"]),typ)
                else:
                    if not nominal(typ):
                        fail("TypeArgumentMismatch",self.detail)
                    variants = self.p.variants[typ[1]]
                    env = dict(zip(self.p.params["type",typ[1]],typ[3]))
                    if kind=="construct":
                        if op["variant"] not in variants:
                            fail("UnknownVariant",self.detail)
                        expected = self.p.substitute(variants[op["variant"]],env,self.detail)
                        val = self.value(op["value"],consume=True) if op["value"] is not None else "Unit"
                        self.same(val,expected)
                    elif kind=="match":
                        self.same(self.value(op["value"],consume=True),typ)
                        result = op["result"] = self.term(op["result"])
                        if variable(result):
                            # The R2 match result is numeric. The only Copy/1
                            # witnesses in this capability certify U8 and U32.
                            self.p.engine.copy(COPY,self.p.requirements[result],self.detail)
                        elif result not in SCALARS:
                            fail("UnsupportedOperation",{**self.detail,"result":show(result),
                                 "reason":"closed-sums/1 match result must be scalar"})
                        arms = [arm["variant"] for arm in op["arms"]]
                        unique(arms,"DuplicateArm",self.detail)
                        if set(arms)-variants.keys():
                            fail("UnknownVariant",self.detail)
                        if set(arms)!=variants.keys():
                            fail("NonExhaustiveMatch",self.detail)
                        for arm in op["arms"]:
                            payload = self.p.substitute(variants[arm["variant"]],env,self.detail)
                            action = arm["yield"]
                            if action=="payload":
                                self.same(payload,result)
                            elif action=="const":
                                self.scalar(result,arm["value"])
                            elif action=="equal":
                                self.same(result,"U8")
                                self.scalar(payload,arm["value"])
                            else:
                                self.same(result,"U32")
                                self.same(payload,"U8")
            self.values[op["id"]] = result
            rows.append((op,result))
        self.detail = {"definition":self.qid,"return":fn["ret"]}
        self.same(self.value(fn["ret"],consume=True),self.p.signatures[self.qid][1],"ResultTypeMismatch")
        return rows
