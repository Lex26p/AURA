"""Materialize statically reachable rank-1 instances for the existing Core1 pipeline."""
from collections import defaultdict
from copy import deepcopy

from frontend import Diagnostic
from generic_frontend import inspect
from generic_semantic import COPY, SCALARS, Program, digest, module_of, nominal, show
from generic_wire import CONCRETE

HOST_SOURCES = ("generics.py","generic_frontend.py","generic_semantic.py","generic_wire.py")


def type_depth(t):
    depth = 0
    pending = [(t,0)]
    while pending:
        node,parents = pending.pop()
        if nominal(node):
            depth = max(depth,parents+1)
            pending.extend((a,parents+1) for a in node[3])
    return depth


def definition_hash(definition):
    # Declaration sets have named members. SSA and parameter order are semantic.
    d = deepcopy(definition)
    if "variants" in d:
        d["variants"].sort(key=lambda v:v["id"])
    for op in d.get("ops",[]):
        if "arms" in op:
            op["arms"].sort(key=lambda arm:arm["variant"])
    for p in d.get("typeParams",[]):
        p["requires"].sort(key=lambda r:(r["interface"],r["version"]))
    return digest("read-definition",d)


class Specialization:
    def __init__(self, program, budget):
        self.p = program
        self.budget = budget
        self.instances = {}
        self.nodes = {}
        self.names = {}
        self.reads = defaultdict(dict)
        self.children = defaultdict(set)
        self.types, self.functions = {}, {}
        self.witness_decl = {
            mid+"."+w["id"]+"@"+str(w["version"]):w
            for mid,mod in self.p.mods.items() for w in mod.get("witnesses",[])
        }

    def type_id(self, t):
        if not nominal(t):
            return digest("scalar-type", {"profile":"Core1/1","id":t})
        return digest("nominal-type", [self.p.project, t[1],t[2],[self.type_id(a) for a in t[3]]])

    def read(self, node, kind, qid, decl):
        self.reads[node][kind+":"+qid] = definition_hash(decl)

    def witness(self, req, arg, scope, detail):
        return self.p.engine.witness(req,show(arg),self.p.witnesses,self.p.visible[scope],detail)

    def record_witness(self, node, req, wid):
        self.read(node,"interface",req["interface"],self.p.interfaces[req["interface"]])
        self.read(node,"witness",wid,self.witness_decl[wid])

    def name_for(self, kind, qid, identity):
        mid = module_of(qid)
        # Extend on a prefix collision or a collision with a user-defined name.
        symbols = self.p.functions if kind=="function" else self.p.types
        for size in range(16,47,2):
            out = mid+".G"+identity.split(":")[1][:size]
            if out not in symbols and (kind,out) not in self.names:
                self.names[kind,out] = identity
                return out
        raise Diagnostic("GeneratedNameCollision", {"definition":qid}, *CONCRETE)

    def start(self, kind, qid, args, scope, chain, parent):
        table = self.p.functions if kind=="function" else self.p.types
        d = table[qid]
        formals = self.p.params[kind,qid]
        line = {"definition":qid,"typeArgs":[show(t) for t in args]}
        chain = [*chain,line]
        detail = {**line,"chain":chain}
        chosen = [(req,self.witness(req,arg,scope,detail))
                  for var,arg in zip(formals,args) for req in self.p.requirements[var]]
        type_ids = [self.type_id(t) for t in args]
        ids = [wid for _,wid in chosen]
        identity = digest("instance", [self.p.project,kind,qid,d.get("version",1),type_ids,ids])
        node = (kind,identity)
        if parent:
            self.children[parent].add(node)
        if formals:
            new = self.p.engine.instance(identity,sorted(self.instances),self.budget["maxInstances"],
                                         max((type_depth(a) for a in args),default=0) + int(kind=="type"),
                                         self.budget["maxTypeDepth"],detail)
        else:
            new = node not in self.nodes
        if not new:
            return node,self.nodes[node],False,detail
        symbol = self.name_for(kind,qid,identity) if formals else qid
        self.nodes[node] = symbol
        self.read(node,kind,qid,d)
        for req,wid in chosen:
            self.record_witness(node,req,wid)
        if formals:
            self.instances[identity] = {"id":identity,"kind":kind,**line,"version":d.get("version",1),
                                        "typeIDs":type_ids,"witnesses":ids,"concrete":symbol}
            if kind=="type":
                self.instances[identity]["typeID"] = self.type_id(("sum",qid,d["version"],args))
        return node,symbol,True,detail

    def stored(self, t, scope, chain, parent):
        if not nominal(t):
            return t
        qid,rev,args = t[1:]
        node,symbol,new,detail = self.start("type",qid,args,scope,chain,parent)
        ref = {"sum":symbol,"version":rev}
        if not new:
            return ref
        env = dict(zip(self.p.params["type",qid],args))
        variants = []
        # Structural argument identities are independent from this physical layout.
        # An argument can be phantom even when its own tag/payload pair would not
        # fit in an enclosing variant's single payload word.
        for arg in args:
            self.argument(arg,scope,detail["chain"],node)
        for variant,template in sorted(self.p.variants[qid].items()):
            payload = self.p.substitute(template,env,detail)
            if nominal(payload):
                raise Diagnostic("ResourceLimit",{**detail,"budgetKind":"maxPayloadWords",
                                 "limit":self.budget["maxPayloadWords"],"required":2,"variant":variant},*CONCRETE)
            variants.append({"id":variant,"payload":payload})
        self.types[symbol] = {"id":symbol.split(".")[1],"version":rev,"variants":variants}
        return ref

    def argument(self, term, scope, chain, parent):
        """Check even erased argument declarations and their witnesses without allocating value storage."""
        if nominal(term):
            qid,_,args = term[1:]
            line = {"definition":qid,"typeArgs":[show(t) for t in args]}
            detail = {**line,"chain":[*chain,line]}
            if type_depth(term)>self.budget["maxTypeDepth"]:
                raise Diagnostic("ResourceLimit",{**detail,"budgetKind":"maxTypeDepth",
                                 "limit":self.budget["maxTypeDepth"]},*CONCRETE)
            self.read(parent,"type",qid,self.p.types[qid])
            for var,arg in zip(self.p.params["type",qid],args):
                for req in self.p.requirements[var]:
                    wid = self.witness(req,arg,scope,detail)
                    self.record_witness(parent,req,wid)
                self.argument(arg,scope,detail["chain"],parent)

    def function(self, qid, args, scope, chain, parent=None):
        node,symbol,new,detail = self.start("function",qid,args,scope,chain,parent)
        if not new:
            return symbol
        count = sum(k=="function" for k,_ in self.nodes)
        if count>32:
            raise Diagnostic("ResourceLimit",{**detail,"budgetKind":"concreteFunctions","limit":32},*CONCRETE)
        for arg in args:
            self.argument(arg,scope,detail["chain"],node)
        home = module_of(qid)
        env = dict(zip(self.p.params["function",qid],args))
        signature,ret = self.p.signatures[qid]
        fn = self.p.functions[qid]

        def actual(t):
            return self.p.substitute(t,env,detail)

        def stored(t):
            return self.stored(actual(t),home,detail["chain"],node)

        params = [{"id":p,"type":stored(t)} for p,t in signature]
        result = stored(ret)
        ops,aliases = [],{}
        for source,typ in self.p.bodies[qid]:
            op = dict(source)
            tag = op["op"]
            if tag=="copy":
                # The only certified Copy witnesses admit scalars. A copy in
                # concrete SSA denotes the same immutable scalar value.
                t = actual(typ)
                selected = self.witness(COPY,t,home,{**detail,"operation":op["id"]})
                self.record_witness(node,COPY,selected)
                aliases[op["id"]] = aliases.get(op["value"],op["value"])
                continue
            for key in ("value","arg","left","right"):
                if key in op and isinstance(op[key],str):
                    op[key] = aliases.get(op[key],op[key])
            if "type" in op:
                op["type"] = stored(op["type"])
            if "result" in op:
                op["result"] = stored(op["result"])
                if op["result"] not in SCALARS:
                    raise Diagnostic("UnsupportedOperation",{**detail,"operation":op["id"],
                                     "reason":"closed-sums/1 match returns a scalar"},*CONCRETE)
            if tag=="call":
                callargs = tuple(actual(t) for t in op.pop("typeArgs"))
                op["function"] = self.function(op["function"],callargs,home,detail["chain"],node)
            if tag=="match":
                op["arms"] = sorted(op["arms"],key=lambda a:a["variant"])
            ops.append(op)
        self.functions[symbol] = {"id":symbol.split(".")[1],"public":fn["public"],"params":params,
                                  "result":result,"ops":ops,"ret":aliases.get(fn["ret"],fn["ret"])}
        return symbol

    def dependencies(self, node):
        pending,seen = [node],set()
        reads = {}
        while pending:
            key = pending.pop()
            if key not in seen:
                reads.update(self.reads[key])
                pending.extend(self.children[key])
                seen.add(key)
        return dict(sorted(reads.items()))


def specialize(model, image, budget):
    program = Program(model,image)
    plan = Specialization(program,budget)
    plan.function(program.entry,(),module_of(program.entry),[])
    modules = {}
    for key,table in (("types",plan.types),("functions",plan.functions)):
        for qid,row in sorted(table.items()):
            mid = module_of(qid)
            modules.setdefault(mid,{"id":mid,"types":[],"functions":[]})[key].append(row)
    for identity,row in plan.instances.items():
        row["dependencies"] = plan.dependencies((row["kind"],identity))
    evidence = {"entry":program.entry,"instances":[plan.instances[i] for i in sorted(plan.instances)],
                "budget":dict(budget),"checkedBodies":sorted(program.bodies),
                "interfaces":[{"interface":qid,"version":d["version"]} for qid,d in sorted(program.interfaces.items())]}
    return {**model,"modules":[modules[k] for k in sorted(modules)]},evidence
