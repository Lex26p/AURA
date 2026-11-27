"""Structural namespace and Mod/1 resolution over already pinned records."""
from heapq import heapify, heappop, heappush

from .wire import Failure, Where, hashed, require


def index(rows,key,ctx):
    result={}
    for i,row in enumerate(rows):
        ident=key(row)
        require(ident not in result,"DuplicateID","binding",ctx.at(i),"unique ID within owner",None,ident)
        result[ident]=row
    return result


def lookup(table,key,ctx,reason,code="MissingTarget"):
    require(key in table,code,"binding",ctx,reason,key,"absent")
    return table[key]


def order(graph,code,reason,contexts):
    pending={k:len(peers) for k,peers in graph.items()}
    dependents={k:[] for k in graph}
    for k,peers in graph.items():
        for peer in peers: dependents[peer].append(k)
    ready=[k for k,n in pending.items() if not n]
    heapify(ready)
    result=[]
    while ready:
        k=heappop(ready)
        result.append(k)
        for other in dependents[k]:
            pending[other]-=1
            if not pending[other]: heappush(ready,other)
    if len(result)!=len(graph):
        unresolved={k for k,n in pending.items() if n}
        k=min(unresolved)
        path=[]
        seen=set()
        while k not in seen:
            path.append(k); seen.add(k)
            k=min(graph[k]&unresolved)
        cycle=path[path.index(k):]+[k]
        raise Failure(code,"binding",contexts[k],reason,"acyclic",["/".join(x) for x in cycle])
    return result


class Structure:
    def __init__(self,packages):
        self.modules={}
        self.defs={}
        self.bindings={}
        self.exports={}
        self.contexts={}
        self.revisions={}
        self.imported={}
        self.projects={}
        self.views={}
        self.graph={}
        self.edges=[]
        self.origins=[]
        self.locks={}
        providers={}
        for rev,pkg in sorted(packages.items()):
            project=pkg["project"]; pid=project["id"]
            ctx=Where(revision=rev)
            self.projects[pid]=project
            self.revisions[pid]=rev
            registry={(r["module"],r.get("def")):r["live"] for r in pkg["snapshot"]["identities"]}
            present=set()
            self.locks[pid]=index(pkg["snapshot"]["locks"],lambda r:r["dependency"],ctx.at("snapshot","locks"))
            for i,m in enumerate(pkg["modules"]):
                mid=m["id"]; k=(pid,mid)
                loc=ctx.at("modules",i,module=mid)
                require(providers.setdefault(mid,k)==k,"InvalidSnapshot","pin",loc,"one provider per ModuleID",providers[mid],k)
                self.contexts[k]=loc
                self.modules[k]=m
                self.graph[k]=set()
                self.defs[k]=index(m["definitions"],lambda d:d["id"],loc.at("definitions"))
                self.exports[k]=index(m["exports"],lambda r:(r["view"],r["id"]),loc.at("exports"))
                self.bindings[k]={}
                self.imported[k]={}
                present.add((mid,None))
                present.update((mid,d) for d in self.defs[k])
                for j,d in enumerate(m["definitions"]):
                    origin={"project":pid,"module":mid,"definition":d["id"],"revision":rev,
                            "path":loc.at("definitions",j).field}
                    if d["kind"]=="function":
                        origin["blocks"]=[{"block":b["id"],"operations":[n["id"] for n in b["operations"]],
                                           "terminator":b["terminator"]["id"]} for b in d["body"]["blocks"]]
                    self.origins.append(origin)
            for mid,did in registry:
                require(did is None or (mid,None) in registry,"InvalidOwnershipTree","pin",ctx.at("snapshot","identities"),
                        "every definition birth record has a registered origin module",mid,did)
            active={k for k,live in registry.items() if live}
            require(present==active,"InvalidSnapshot","pin",ctx.at("snapshot","identities"),
                    "live birth registry exactly matches entities",str(next(iter(sorted(present-active,key=str)),None)),
                    str(next(iter(sorted(active-present,key=str)),None)))
            for row in self.locks[pid].values():
                target=packages[row["revision"]]
                require(target["project"]["id"]==row["project"],"InvalidSnapshot","pin",ctx.at("snapshot","locks",row["dependency"]),
                        "lock revision owns project",row["project"],target["project"]["id"])
        self._bind()

    def _bind(self):
        parents={k:set() for k in self.modules}
        for k,m in self.modules.items():
            ctx=self.contexts[k]
            if "parent" in m:
                parent=(k[0],m["parent"])
                lookup(self.modules,parent,ctx.at("parent"),"parent module exists","InvalidOwnershipTree")
                parents[k].add(parent)
            for (view,slot),row in self.exports[k].items():
                loc=ctx.at("exports",slot)
                d=lookup(self.defs[k],row["target"],loc,"exported definition")
                require(d["visibility"]=="public","PrivateAccess","binding",loc.at(definition=d["id"]),"public export slot", "public","private")
        order(parents,"InvalidOwnershipTree","structural ownership tree",self.contexts)
        for k,m in self.modules.items():
            ctx=self.contexts[k]
            for imp in m["imports"]:
                loc=ctx.at("imports",imp["id"],route=(imp["id"],imp["view"],imp["slot"]))
                pid=k[0]
                if "dependency" in imp:
                    lock=lookup(self.locks[pid],imp["dependency"],loc,"pinned dependency slot","MissingImport")
                    pid=lock["project"]
                    require((lock["module"],lock["view"],lock["slot"],lock["interface"])==
                            (imp["provider"],imp["view"],imp["slot"],imp["interface"]),"ContractMismatch","binding",loc,
                            "lock binds exact provider, view, slot and interface")
                target=(pid,imp["provider"])
                lookup(self.modules,target,loc.at("provider"),"import provider ModuleID")
                exp=lookup(self.exports[target],(imp["view"],imp["slot"]),loc.at("slot"),"public view and export slot","ClosedExport")
                require(imp["expected"]=={"module":target[1],"def":exp["target"]},"MissingTarget","binding",loc.at("expected"),
                        "exact imported definition",imp["expected"],exp["target"])
                self.bindings[k][imp["id"]]=(target,exp["target"])
                self.imported[k][(target[1],exp["target"])]=target
                self.graph[k].add(target)
                self.edges.append({"kind":"directImport","from":list(k),"to":list(target),"binding":imp["id"],
                                   "view":imp["view"],"slot":imp["slot"],"definition":exp["target"]})
        self.order=order(self.graph,"ModuleCycle","Mod/1 import DAG",self.contexts)
        for pid,locks in self.locks.items():
            ctx=Where(revision=self.revisions[pid])
            for name,lock in locks.items():
                loc=ctx.at("snapshot","locks",name)
                target=(lock["project"],lock["module"])
                exp=lookup(self.exports,target,loc,"lock provider ModuleID")
                lookup(exp,(lock["view"],lock["slot"]),loc,"lock export","ClosedExport")
                self.interface(target,lock["view"],lock["interface"],loc)
        for k in self.order:
            for imp in self.modules[k]["imports"]:
                dest,_=self.bindings[k][imp["id"]]
                self.interface(dest,imp["view"],imp["interface"],self.contexts[k].at("imports",imp["id"]))

    def target(self,k,address,kinds,ctx):
        target=k if address["module"]==k[1] else None
        if target is None:
            target=lookup(self.imported[k],(address["module"],address["def"]),ctx,"foreign DefID through exact import","MissingImport")
        d=lookup(self.defs[target],address["def"],ctx,"definition exists in owner")
        require(d["kind"] in kinds,"InvalidReference","binding",ctx,"reference kind",sorted(kinds),d["kind"])
        return target,d

    def callee(self,k,address,ctx):
        if "binding" in address:
            dest,did=lookup(self.bindings[k],address["binding"],ctx,"declared direct binding","MissingImport")
        else:
            dest,did=k,address["local"]
        d=lookup(self.defs[dest],did,ctx,"direct call DefID")
        require(d["kind"]=="function","InvalidReference","binding",ctx,"call references function","function",d["kind"])
        return dest,d

    def view(self,k,view,ctx):
        cache_key=(k,view)
        if cache_key not in self.views:
            # W0 public_view projection, with an iterative worklist for nominal chains.
            m=self.modules[k]; slots=[]; facts={}
            for (v,slot),exp in sorted(self.exports[k].items()):
                if v!=view: continue
                d=self.defs[k][exp["target"]]
                fact={key:val for key,val in d.items() if key not in ("body","initial")}
                if d["kind"]=="function": fact["contract"]=d["body"]["contract"]
                slots.append({"id":slot,"definition":fact})
            todo=list(slots)
            while todo:
                obj=todo.pop()
                if isinstance(obj,list): todo.extend(obj)
                elif isinstance(obj,dict):
                    if "nominal" not in obj:
                        todo.extend(obj.values()); continue
                    addr=obj["nominal"]; ident=(addr["module"],addr["def"])
                    if ident in facts: continue
                    dest,d=self.target(k,addr,{"enum","record"},ctx)
                    if dest==k:
                        facts[ident]={"key":addr,"layout":d}
                        todo.extend(d.get("fields",[]))
                    else:
                        routes=[{key:imp[key] for key in ("provider","view","slot","interface")}
                                for imp in sorted(m["imports"],key=lambda x:x["id"]) if imp["expected"]==addr]
                        facts[ident]={"key":addr,"routes":routes}
            obj={"project":k[0],"module":k[1],"view":view,"slots":slots,"profile":"Core0","opVersion":1,
                 "codecVersion":1,"platform":"linux-x64/1","typeFacts":[facts[key] for key in sorted(facts)]}
            self.views[cache_key]=(obj,hashed("interface",obj))
        return self.views[cache_key][0]

    def interface(self,k,view,expected,ctx):
        self.view(k,view,ctx)
        cache_key=(k,view)
        require(self.views[cache_key][1]==expected,"ContractMismatch","binding",ctx,
                "W0 InterfaceHash",expected,self.views[cache_key][1])
