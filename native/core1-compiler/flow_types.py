"""Nominal layout, module scope and rank-one type substitution for data-flow/1."""
from frontend import Diagnostic
from generic_semantic import COPY, Program, digest


def fail(code, detail):
    raise Diagnostic(code, detail, "flow", "frontend")


def definition_id(owner, kind, qid, version):
    return digest("flow-definition",[owner,kind,qid,version])


def spelling(qid,version,args):
    return qid+"@"+str(version)+("<"+",".join(args)+">" if args else "")


class Types:
    def __init__(self, model, owners):
        self.project=model["project"]["id"]
        self.capabilities={r["id"]:r["version"] for r in model["project"]["requires"]}
        self.mods={m["id"]:m for m in model["modules"]}
        if len(self.mods)!=len(model["modules"]):
            fail("DuplicateDefinition","module")
        self.visible=Program.import_closures(self)
        self.owners={m:(owners or {}).get(m,self.project) for m in self.mods}
        self.decls={}
        self.functions={}
        self.definitions={}
        self.layouts={}
        self.active=set()
        self.copy_witnesses=[]
        self.copy_interface=False
        for scalar in ("U8","U32","Unit"):
            self.layouts[scalar]={"kind":"scalar","words":int(scalar!="Unit"),"copy":True,
                                  "typeID":digest("scalar-type",{"profile":"Core1/1","id":scalar})}
        for mid,m in self.mods.items():
            for decl in m.get("interfaces",[]):
                if mid+"."+decl["id"]!="traits.Copy" or decl["version"]!=1 or self.copy_interface:
                    fail("UnknownConstraint",decl)
                self.copy_interface=True
            for w in m.get("witnesses",[]):
                if w["type"] not in ("U8","U32") or w["version"]!=1 or w["interface"]!=COPY:
                    fail("InvalidWitness",w)
                if mid!="traits":
                    fail("OrphanWitness",{"module":mid,"witness":w["id"],"interface":"traits.Copy"})
                self.copy_witnesses.append((mid,w["type"],w["id"]))
            for group,index,kind in (("types",self.decls,"type"),("functions",self.functions,"function")):
                for row in m[group]:
                    qid=mid+"."+row["id"]
                    version=row.get("version",1)
                    if qid in index or not version:
                        fail("DuplicateDefinition",qid)
                    index[qid]=row
                    self.definitions[kind+":"+qid]={
                        "definition":qid,"definitionID":definition_id(self.owners[mid],kind,qid,version),
                        "version":version,"owner":self.owners[mid],"bodyHash":digest("read-definition",row)}
        if any("traits" not in self.visible[m] for m,_,_ in self.copy_witnesses) or (
                self.copy_witnesses and not self.copy_interface):
            fail("UnknownConstraint","traits.Copy")

    def access(self, qid, mid, table):
        scope=qid.split(".")[0]
        if qid not in table:
            fail("UnresolvedDefinition",qid)
        if scope not in self.visible[mid] or (scope!=mid and not table[qid].get("public",True)):
            fail("InvisibleDefinition",{"module":mid,"definition":qid})
        return table[qid]

    def bind(self, qid, decl, args):
        params=decl.get("typeParams",[])
        if params and self.capabilities.get("generics")!=1:
            fail("MissingCapability","generics/1")
        if len(params)!=len(args):
            fail("TypeArgumentCount",qid)
        mid=qid.split(".")[0]
        for p,arg in zip(params,args):
            if p["requires"]:
                if not self.copy_interface or "traits" not in self.visible[mid]:
                    fail("UnknownConstraint",qid)
                if not self.layouts[arg]["copy"]:
                    fail("UnsatisfiedConstraint",{"definition":qid,"type":arg,"interface":"traits.Copy"})
                if arg in ("U8","U32"):
                    witnesses=[ident for owner,t,ident in self.copy_witnesses if t==arg and owner in self.visible[mid]]
                    if len(witnesses)!=1:
                        fail("AmbiguousWitness" if witnesses else "MissingWitness",{"type":arg,"definition":qid})
        return dict(zip((p["id"] for p in params),args))

    def symbolic(self, qid, decl):
        args=[]
        for p in decl.get("typeParams",[]):
            key="$"+qid+"."+p["id"]
            self.layouts[key]={"kind":"parameter","copy":bool(p["requires"]),"words":1,"typeID":key}
            args.append(key)
        return args

    def resolve(self, t, env, mid):
        if isinstance(t,str):
            return t
        if "param" in t:
            if t["param"] not in env:
                fail("UnknownTypeParameter",t["param"])
            return env[t["param"]]
        if "lease" in t or "vec" in t:
            self.ownership_profile()
            if "lease" in t:
                key="Lease"
                self.layouts[key]={"kind":"lease","words":1,"copy":False,
                                   "typeID":digest("owned-mapping","generic-ownership/1")}
                return key
            elem=self.resolve(t["vec"],env,mid)
            desc=self.layouts[elem]
            if elem=="Unit" or desc["kind"] in ("range","loan"):
                fail("InvalidVecElement",elem)
            key="vec<"+elem+">"
            self.layouts[key]={"kind":"vec","element":elem,"copy":False,"words":1,
                               "typeID":digest("owning-vec",desc["typeID"])}
            return key
        if "slice" in t:
            if self.capabilities.get("slices")!=1: fail("MissingCapability","slices/1")
            inner=self.resolve(t["slice"],env,mid)
            if not self.layouts[inner]["copy"] or inner=="Unit" or self.layouts[inner]["kind"]=="range":
                fail("InvalidRangeElement",inner)
            key="range<"+inner+">"
            self.layouts[key]={"kind":"range","words":2,"element":inner,"copy":True,
                               "typeID":digest("flow-range",self.layouts[inner]["typeID"])}
            return key
        kind="record" if "record" in t else "sum"
        qid=t[kind]
        decl=self.access(qid,mid,self.decls)
        if decl["version"]!=t["version"] or ("fields" in decl)!=(kind=="record"):
            fail("NominalTypeMismatch",t)
        args=[self.resolve(arg,env,mid) for arg in t.get("args",[])]
        return self.nominal(qid,args)

    def ownership_profile(self):
        for cap in ("allocation","generic-ownership"):
            if self.capabilities.get(cap)!=1: fail("MissingCapability",cap+"/1")

    def loan(self,vec):
        key="loan<"+self.layouts[vec]["element"]+">"
        self.layouts[key]={"kind":"loan","element":self.layouts[vec]["element"],"words":1,"copy":False,
                           "typeID":digest("vec-loan",self.layouts[vec]["typeID"])}
        return key

    def nominal(self,qid,args):
        decl=self.decls[qid]
        env=self.bind(qid,decl,args)
        key=spelling(qid,decl["version"],args)
        if key in self.layouts:
            return key
        if qid in self.active or len(self.active)>=12:
            fail("RecursiveValueLayout",qid)
        self.active.add(qid)
        mid=qid.split(".")[0]
        prop="fields" if "fields" in decl else "variants"
        kind="record" if prop=="fields" else "sum"
        info=self.definitions["type:"+qid]
        entries=[]
        width=0
        copy=decl.get("ownership")!="move"
        for i,item in enumerate(decl[prop]):
            field=self.resolve(item["type" if prop=="fields" else "payload"],env,mid)
            child=self.layouts[field]
            if child["kind"]=="range":
                fail("BorrowEscape",qid+"."+item["id"])
            if field=="Unit" and prop=="fields":
                fail("InvalidFieldType",qid+"."+item["id"])
            entries.append({"id":item["id"],"type":field,**({"offset":width} if prop=="fields" else {"tag":i})})
            width=width+child["words"] if prop=="fields" else max(width,child["words"])
            copy=copy and child["copy"]
        width+=int(prop=="variants")
        if width>256:
            fail("LayoutLimit",qid)
        tids=[self.layouts[arg]["typeID"] for arg in args]
        self.layouts[key]={"kind":kind,prop:entries,"words":width,"copy":copy,
                           "typeID":digest("nominal-type",[self.owners[mid],qid,decl["version"],tids]),**info}
        self.active.remove(qid)
        return key

