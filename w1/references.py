"""Bind scoped identifiers. No type inference, execution, dominance or borrow analysis."""
from .wire import FORMS, OPS, Where, require
from .resolve import index, lookup


def type_refs(s,k,t,regions,ctx):
    while isinstance(t,dict):
        if "nominal" in t:
            s.target(k,t["nominal"],{"record","enum"},ctx.at("nominal"))
            return
        if "ref" in t:
            require(t["region"] in regions,"MissingTarget","binding",ctx.at("region"),"declared region",t["region"])
            t=t["to"]; ctx=ctx.at("to")
        elif "array" in t:
            t=t["element"]; ctx=ctx.at("element")
        else: return


def field_ids(d):
    return {f["id"] for f in d["fields"]}


def constant(s,k,c,ctx):
    if "array" in c:
        for i,v in enumerate(c["array"]): constant(s,k,v,ctx.at("array",i))
    elif "record" in c:
        _,d=s.target(k,c["record"],{"record"},ctx.at("record"))
        fields=index(c["fields"],lambda x:x["field"],ctx.at("fields"))
        require(fields.keys()==field_ids(d),"BadField","binding",ctx,"registered record fields",sorted(field_ids(d)),sorted(fields))
        for name,x in fields.items(): constant(s,k,x["value"],ctx.at("fields",name))
    elif "enum" in c:
        _,d=s.target(k,c["enum"],{"enum"},ctx.at("enum"))
        require(c["variant"] in d["variants"],"BadVariant","binding",ctx,"variant of declared enum",None,c["variant"])
    elif "ok" in c: constant(s,k,c["ok"],ctx.at("ok"))
    elif "err" in c:
        require(c["err"] in FORMS[c["form"]]["errors"],"BadTag","binding",ctx,"error in named Result",None,c["err"])


class Function:
    def __init__(self,s,k,d,ctx):
        self.s,self.k,self.ctx=s,k,ctx
        body=d["body"]
        sig=body["contract"]
        self.result_type=sig["result"]
        self.regions=set(sig["regions"])
        self.params=index(sig["parameters"],lambda p:p["id"],ctx.at("contract","parameters"))
        self.blocks=index(body["blocks"],lambda b:b["id"],ctx.at("blocks"))
        lookup(self.blocks,body["entry"],ctx.at("entry"),"function entry BlockID","BadTarget")
        self.block_params={}
        self.nodes={}
        work=[]
        for i,b in enumerate(body["blocks"]):
            place=ctx.at("blocks",i)
            bp=index(b["parameters"],lambda p:p["id"],place.at("parameters"))
            self.block_params[b["id"]]=bp
            for p in bp.values(): type_refs(s,k,p["type"],self.regions,place.at("parameters",p["id"]))
            for j,n in enumerate(b["operations"]+[b["terminator"]]):
                end=j==len(b["operations"])
                loc=place.at(*(("terminator",) if end else ("operations",j)),node=n["id"])
                require(OPS[n["op"]]["terminator"]==end,"BadTerminator","structure",loc,"one final terminator per block")
                require(n["id"] not in self.nodes,"DuplicateID","binding",loc.at("id"),"NodeID unique within DefID",None,n["id"])
                self.nodes[n["id"]]=n
                work.append((n,loc))
        for p in self.params.values(): type_refs(s,k,p["type"],self.regions,ctx.at("contract","parameters",p["id"]))
        type_refs(s,k,sig["result"],self.regions,ctx.at("contract","result"))
        for i,e in enumerate(sig["effects"]):
            if "region" in e:
                require(e["region"] in self.regions,"MissingTarget","binding",ctx.at("contract","effects",i),
                        "effect references declared region",None,e["region"])
        for n,loc in work: self.operation(n,loc)

    def value(self,v,ctx):
        if "block" in v:
            params=lookup(self.block_params,v["block"],ctx,"value block reference","BadTarget")
            lookup(params,v["param"],ctx,"block parameter ID")
        elif "param" in v: lookup(self.params,v["param"],ctx,"function parameter ID")
        elif "node" in v:
            n=lookup(self.nodes,v["node"],ctx,"function-local NodeID")
            require(not OPS[n["op"]]["terminator"],"InvalidReference","binding",ctx,"output slot of value-producing node")

    def nominal(self,owner,address,kinds,ctx):
        dest,d=self.s.target(owner,address,kinds,ctx)
        if dest!=self.k:
            require(d["visibility"]=="public","PrivateAccess","binding",ctx,"foreign nominal declaration is public",None,d["id"])
            lookup(self.s.imported[self.k],(dest[1],d["id"]),ctx,"legal caller route to foreign nominal type","MissingImport")
        return dest,d

    def declared(self,v,ctx):
        """Trace only declared origins needed to resolve field/variant names."""
        seen=set(); fields=[]; owner=self.k
        while "node" in v:
            nid=v["node"]
            require(nid not in seen,"InvalidReference","binding",ctx,"finite declaration origin for projection")
            seen.add(nid)
            n=lookup(self.nodes,nid,ctx,"value producer")
            op,a=n["op"],n["args"]
            if op in {"copy","move","borrow.read","borrow.write","ref.load","record.field"}:
                if op=="record.field": fields.append(a[1])
                v=a[0]; continue
            if op in {"stack.place","record.make","enum.make","array.make"}: t=a[0]
            elif op=="static.place":
                owner,d=self.s.target(self.k,a[0],{"static"},ctx); t=d["type"]
            elif op=="call":
                owner,d=self.s.callee(self.k,a[0],ctx); t=d["body"]["contract"]["result"]
            elif op in ("result.ok","result.err"): t={"result":a[0]}
            else:
                name=OPS[op]["result"]
                t={"result":name} if name in FORMS else name
            break
        else:
            if "block" in v:
                t=lookup(lookup(self.block_params,v["block"],ctx,"BlockID"),v["param"],ctx,"ParamID")["type"]
            elif "param" in v: t=lookup(self.params,v["param"],ctx,"parameter")["type"]
            else: t=None
        for field in reversed(fields):
            while isinstance(t,dict) and "ref" in t: t=t["to"]
            require(isinstance(t,dict) and "nominal" in t,"InvalidReference","binding",ctx,"nominal origin for FieldID")
            owner,d=self.nominal(owner,t["nominal"],{"record"},ctx)
            t=lookup({f["id"]:f for f in d["fields"]},field,ctx,"record field","BadField")["type"]
        while isinstance(t,dict) and "ref" in t: t=t["to"]
        return owner,t

    def edge(self,e,implicit,ctx):
        b=lookup(self.blocks,e["target"],ctx.at("target"),"block in this function","BadTarget")
        require(len(e["args"])+implicit==len(b["parameters"]),"InvalidReference","binding",ctx,
                "edge argument count including implicit payload",len(b["parameters"]),len(e["args"])+implicit)
        for i,v in enumerate(e["args"]): self.value(v,ctx.at("args",i))

    def operation(self,n,ctx):
        op,a=n["op"],n["args"]
        for i,(role,x) in enumerate(zip(OPS[op]["wire"],a,strict=True)):
            loc=ctx.at("args",i)
            if role=="v": self.value(x,loc)
            elif role=="values":
                for j,v in enumerate(x): self.value(v,loc.at(j))
            elif role=="type": type_refs(self.s,self.k,x,self.regions,loc)
            elif role=="def": self.s.target(self.k,x,{"static"},loc)
            elif role=="edge": self.edge(x,int(op=="result.propagate" or op=="array.read" and i==2),loc)
            elif role=="cases":
                for j,case in enumerate(x):
                    self.edge(case["edge"],int(op=="matchResult" and case["tag"]=="Ok"),loc.at(j,"edge"))
            elif role=="fields":
                for j,f in enumerate(x): self.value(f["value"],loc.at(j,"value"))
        if op=="call":
            _,d=self.s.callee(self.k,a[0],ctx.at("args",0))
            sig=d["body"]["contract"]
            require({r["formal"] for r in a[1]}==set(sig["regions"]) and
                    all(r["actual"] in self.regions for r in a[1]),"InvalidReference","binding",ctx.at("args",1),
                    "complete region binding from callee to caller")
            require(len(a[2])==len(sig["parameters"]),"InvalidReference","binding",ctx.at("args",2),
                    "call argument count",len(sig["parameters"]),len(a[2]))
        elif op in ("record.make","enum.make"):
            kind="record" if op=="record.make" else "enum"
            require(isinstance(a[0],dict) and "nominal" in a[0],"InvalidReference","binding",ctx,"constructor references nominal declaration")
            _,d=self.s.target(self.k,a[0]["nominal"],{kind},ctx)
            if kind=="record":
                require({x["field"] for x in a[1]}==field_ids(d),"BadField","binding",ctx.at("args",1),"all fields of nominal owner")
            else: require(a[1] in d["variants"],"BadVariant","binding",ctx.at("args",1),"variant of nominal owner",None,a[1])
        elif op in ("enum.match","record.field"):
            owner,t=self.declared(a[0],ctx)
            require(isinstance(t,dict) and "nominal" in t,"InvalidReference","binding",ctx,"nominal declaration for projection")
            if op=="record.field":
                _,d=self.nominal(owner,t["nominal"],{"record"},ctx)
                require(a[1] in field_ids(d),"BadField","binding",ctx.at("args",1),"FieldID belongs to record",d["id"],a[1])
            else:
                _,d=self.nominal(owner,t["nominal"],{"enum"},ctx)
                require({c["tag"] for c in a[1]}==set(d["variants"]),"BadVariant","binding",ctx,"declared enum case labels")
        elif op=="result.err":
            require(a[1] in FORMS[a[0]]["errors"],"BadTag","binding",ctx,"error declared by Result form")
        elif op=="matchResult":
            # Case labels are references; type compatibility of the scrutinee is W2.
            tags={c["tag"] for c in a[1]}
            known={"Ok"}|{e for f in FORMS.values() for e in f["errors"]}
            require(tags<=known,"BadTag","binding",ctx,"registered Result tags",None,sorted(tags-known))
            _,decl=self.declared(a[0],ctx)
            if isinstance(decl,dict) and "result" in decl:
                labels={"Ok",*FORMS[decl["result"]]["errors"]}
                require(tags==labels,"IncompleteMatch","binding",ctx,"complete declared Result labels",sorted(labels),sorted(tags))
        elif op=="result.propagate":
            _,decl=self.declared(a[0],ctx)
            if isinstance(decl,dict) and "result" in decl:
                errors=FORMS[decl["result"]]["errors"]
                require(set(errors)=={m["from"] for m in a[2]},"IncompleteMatch","binding",ctx,"declared Result error routes",errors)
            out=self.result_type
            if isinstance(out,dict) and "result" in out:
                require(all(m["to"] in FORMS[out["result"]]["errors"] for m in a[2]),"BadTag","binding",ctx,"error label in enclosing Result")
        elif op in ("port.emit034","port.write"):
            port="stdout034/1" if op=="port.emit034" else "stdout.bytes/1"
            require(port in self.s.projects[self.k[0]]["ports"],"MissingTarget","binding",ctx,"registered project port",port)


def bind_bodies(s):
    for k in s.order:
        ctx=s.contexts[k]
        m=s.modules[k]
        for j,d in enumerate(m["definitions"]):
            loc=ctx.at("definitions",j,definition=d["id"])
            if d["kind"]=="record":
                fields=index(d["fields"],lambda f:f["id"],loc.at("fields"))
                for name,f in fields.items(): type_refs(s,k,f["type"],set(),loc.at("fields",name))
            elif d["kind"]=="static":
                type_refs(s,k,d["type"],set(),loc.at("type"))
                constant(s,k,d["initial"],loc.at("initial"))
            elif d["kind"]=="function": Function(s,k,d,loc.at("body"))
    for pid,p in s.projects.items():
        k=(pid,p["entry"]["module"])
        loc=Where(revision=s.revisions[pid]).at("project")
        require(k in s.modules,"MissingTarget","binding",loc.at("entry"),"project entry ModuleID")
        s.target(k,p["entry"],{"function"},loc.at("entry"))
