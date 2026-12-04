"""Project-local identities and source projections of the admitted Core1 model."""
from collections import defaultdict
import re

from ai_common import identity as pin, require


def at(model,path):
    for key in path:
        model=model[key]
    return model


def track(model,index):
    """Keep objects alive until the transaction finishes, preventing Python id reuse."""
    tracked={}
    for uid,row in index["nodes"].items():
        if row["path"] is not None:
            obj=at(model,row["path"])
            tracked[id(obj)]=(obj,uid)
    return tracked


def anchors(model,tracked):
    kept={}
    def visit(obj,path):
        if not isinstance(obj,(dict,list)):
            return
        if id(obj) in tracked:
            kept[path]=tracked[id(obj)][1]
        for k,v in (obj.items() if isinstance(obj,dict) else enumerate(obj)):
            visit(v,path+(k,))
    visit(model,())
    return kept


def source_ops(body):
    """Visit instruction/operand lists, excluding selector lists and match tags."""
    def block(values,path,parent):
        if isinstance(values,list):
            for i,node in enumerate(values):
                yield from expr(node,path+(i,),parent,path)
    def expr(node,path,parent,owner_block):
        if not isinstance(node,list) or not node or not isinstance(node[0],str):
            return
        yield path,parent,owner_block,node
        op=node[0]
        for i,child in enumerate(node[1:],1):
            current=path+(i,)
            if op=="match" and i==2:
                for j,arm in enumerate(child):
                    if isinstance(arm,list) and arm:
                        yield from block(arm[-1],current+(j,len(arm)-1),path)
            elif (op in ("if","while") and i>=2 or op in ("channel.send","channel.receive","try.push") and i>=4 or op.startswith("with.") and
                  (i==len(node)-1 or op=="with.tryLock" and i>=3) or op=="unsafe" and i==1):
                yield from block(child,current,path)
            elif not (op=="apply" and i in (2,3) or op=="fn.call" and i==2):
                yield from expr(child,current,path,owner_block)
    yield from block(body,(),None)


def attach_lowering(index,lowering):
    """Bind verified assembly ranges to the transaction's admitted source occurrences."""
    spans={}
    for name,trace in lowering.get("functions",{}).items():
        if trace:
            by_site=defaultdict(list)
            for start,end,site in trace.get("lines",[]):
                if site:
                    by_site[site].append([start,end])
            spans[name]=by_site
    nodes=index["nodes"]
    for row in nodes.values():
        for binding in row.get("origin",[]):
            name=nodes[binding["instance"]]["name"]
            if name in spans:
                binding["assemblyLines"]=spans[name].get(binding["producerID"],[])


def build(model,plan,*,namespace=None,anchors=None,seed="initial",lowering=None,visibility=None):
    """Index one resolved, immutable CJ1 value using the compiler's exact decisions."""
    from ai_graph import connect
    project=model["project"]
    namespace=namespace or "ai:"+pin("project",project["id"])[7:31]
    hints=anchors or {}
    visibility=visibility or {}
    plan=plan or {}
    nodes={}
    names={}
    types=plan.get("types",{})
    instances=defaultdict(list)
    for fn in plan.get("functions",[]):
        instances[fn["definition"]].append(fn)

    def put(kind,name,parent,module,path,value,*,key=None,qualified=None,public=False,**extra):
        birth=["derived" if path is None else seed,parent,kind,name if key is None else key]
        uid=namespace if kind=="project" else hints.get(path,namespace+":"+kind+":"+pin("birth",birth)[7:31])
        require(uid not in nodes,"InvalidPatch","duplicate logical identity",id=uid)
        if path is not None and kind!="project":
            require(uid.startswith(namespace+":"+kind+":"),"InvalidPatch","identity kind or namespace",id=uid)
        public=public or visibility.get(uid) in (True,"public")
        fullname=qualified or name
        row={"id":uid,"kind":kind,"name":name,"qualified":fullname,"parent":parent,"module":module,
             "path":list(path) if path is not None else None,"public":public,
             "visibility":"public" if public else "private","hash":pin("cj1-element",value),**extra}
        nodes[uid]=row
        if kind not in ("operation","specialization"):
            names[kind,fullname]=uid
        return row

    put("project",project["id"],None,None,("project",),project,public=True)
    functions=[]
    exports={b["function"] for mod in model["modules"]
             for b in mod.get("foreign",{}).get("bindings",[]) if "function" in b}
    for mi,mod in enumerate(model["modules"]):
        mp=("modules",mi)
        modname=mod["id"]
        mid=put("module",modname,namespace,None,mp,mod)["id"]
        for i,t in enumerate(mod.get("types",[])):
            tp=mp+("types",i)
            n=t["id"]
            layout=types.get(n,{})
            tr=put("type",n,mid,mid,tp,t,qualified=modname+"."+n,
                   signature=t,semantic={"layout":layout,"ownership":layout.get("ownership")})
            for category in ("fields","variants"):
                for j,binding in enumerate(t.get(category,[])):
                    kind="field" if category=="fields" else "variant"
                    offsets=layout.get("offsets",[])
                    put(kind,binding[0],tr["id"],mid,tp+(category,j),binding,qualified=tr["qualified"]+"."+binding[0],
                        signature={"type":binding[1]} ,semantic={"type":binding[1],"ordinal":j,
                        "offset":offsets[j] if kind=="field" and j<len(offsets) else None})
        groups=[("atomics","atomic"),("channels","channel"),("mutexes","mutex")]
        for plural,kind in groups:
            for i,obj in enumerate(mod.get(plural,[])):
                n=obj[0] if isinstance(obj,list) else obj["id"]
                q=modname+"."+n
                dec=plan.get({"atomic":"atomics","channel":"executionChannels","mutex":"executionMutexes"}[kind],{}).get(q)
                put(kind,n,mid,mid,mp+(plural,i),obj,qualified=q,signature=obj,semantic={"declaration":dec})
        for i,obj in enumerate(mod.get("startup",{}).get("statics",[])):
            put("constant" if obj[1]=="rodata" else "static",obj[0],mid,mid,mp+("startup","statics",i),
                obj,qualified=modname+"."+obj[0],signature={"type":"U64","section":obj[1]})
        for section,kind in (("signatures","abi"),("bindings","binding")):
            for i,obj in enumerate(mod.get("foreign",{}).get(section,[])):
                put(kind,obj["id"],mid,mid,mp+("foreign",section,i),obj,qualified=modname+"."+obj["id"],
                    signature=obj,public=True,semantic={"abi":plan.get("foreign",{}).get(section,{}).get(obj["id"])})
        for i,fn in enumerate(mod.get("functions",[])):
            n=fn["id"]
            q=modname+"."+n
            path=mp+("functions",i)
            signature={k:fn[k] for k in ("params","result","typeParams","witnessParams","borrows") if k in fn}
            row=put("function",n,mid,mid,path,fn,qualified=q,signature=signature,
                    bodyHash=pin("function-body",[fn["locals"],fn["body"]]),
                    public=q==project["entry"] or n in exports)
            functions.append((row,fn))

    nominal={r["name"]:uid for uid,r in nodes.items() if r["kind"]=="type"}
    witness_ids={r["name"]:uid for uid,r in nodes.items() if r["kind"]=="function"}
    for row,fn in functions:
        admitted=instances[row["qualified"]]
        semantics={}
        from_source=defaultdict(list)
        for f in admitted:
            spec=plan.get("specializations",{}).get(f["id"])
            instance=row["id"]
            if spec:
                _,args,witness=spec
                resolved_args=[re.sub(r"[A-Za-z][A-Za-z0-9_]*",lambda m:nominal.get(m[0],m[0]),t) for t in args]
                sr=put("specialization",f["id"],row["id"],row["module"],None,
                       [spec,fn],key=[resolved_args,[witness_ids.get(w,w) for w in witness]],qualified=row["qualified"]+"["+f["id"]+"]",
                       signature={"arguments":args,"witnesses":witness,"constraints":fn.get("witnessParams",[])},
                       definition=row["id"])
                instance=sr["id"]
            sig={k:f[k] for k in ("params","result","abi","effects","directEffects","parameterModes",
                                    "resultMode","lifetimeBasis","domain") if k in f}
            semantics[instance]=sig
            if spec:
                sr["semantic"]=sig
            for op in f["operations"]:
                fact={k:v for k,v in op.items() if k not in ("id","path","sourcePath","sourceOp")}
                binding={"instance":instance,"producerID":op["id"],"planPath":op["path"],"facts":fact}
                from_source[tuple(op["sourcePath"])].append(binding)
        row["semantic"]={"instances":semantics,"effects":sorted({e for sig in semantics.values() for e in sig["effects"]})}
        raw_paths={p:(parent,block,obj) for p,parent,block,obj in source_ops(fn["body"])}
        # The checker may normalize an address or specialized profile form not
        # recognized by the source walker. Keep every admitted source occurrence.
        for p in from_source.keys()-raw_paths.keys():
            owner=p[:-1]
            while owner and owner not in raw_paths:
                owner=owner[:-1]
            raw_paths[p]=(owner or None,raw_paths[owner][1] if owner else (),at(fn["body"],p))
        operation_ids={}
        counts=defaultdict(int)
        function_path=tuple(row["path"])+("body",)
        for path,(parent,block,obj) in sorted(raw_paths.items()):
            parent_id=operation_ids.get(parent,row["id"])
            if not isinstance(obj,list) or not obj:
                continue
            opname=obj[0]
            fingerprint=pin("source-operation",obj)
            ordinal=counts[parent_id,fingerprint]
            counts[parent_id,fingerprint]+=1
            facts=from_source.get(path,[])
            op=put("operation",opname,parent_id,row["module"],function_path+path,obj,
                   key=[fingerprint,ordinal],qualified=row["qualified"]+"."+str(opname),
                   definition=row["id"],sourcePath=list(path),blockPath=list(block),
                   semantic={"instances":{f["instance"]:f["facts"] for f in facts}},
                   origin=[{k:v for k,v in f.items() if k!="facts"} for f in facts])
            operation_ids[path]=op["id"]
        for path,op_id in operation_ids.items():
            _,block,_=raw_paths[path]
            owner=block[:-1]
            while owner and owner not in operation_ids:
                owner=owner[:-1]
            owner_id=operation_ids.get(owner,row["id"])
            role="body"
            if owner:
                container=at(fn["body"],owner)
                branch=block[len(owner):]
                if container[0]=="match" and len(branch)>1:
                    role="case:"+container[2][branch[1]][0]
                elif container[0]=="if":
                    role="then" if branch[0]==2 else "else"
                elif container[0] in ("try.push","channel.receive","channel.send","with.tryLock"):
                    role="success" if branch[0]==len(container)-2 else "failure"
            nodes[op_id]["block"]={"id":pin("block",[owner_id,role]),"owner":owner_id,"role":role}
    for uid,row in tuple(nodes.items()):
        sig=row.get("signature",{})
        sem=row.get("semantic",{})
        if row["kind"] in ("function","abi"):
            type_names=[p[1] if isinstance(p,list) else p for p in sig.get("params",[])]
            type_names.append(sig["result"])
            # An ABI client can depend on a transitively nested field's layout
            # even when all the spellings in its function signature survive.
            def shape(t,visiting):
                desc=types.get(t)
                if not desc or t in visiting:
                    return t
                children=[typ for _,typ in desc.get("fields",[])+desc.get("variants",[])]
                if "element" in desc:
                    children.append(desc["element"])
                return pin("abi-shape",[desc,[shape(child,visiting|{t}) for child in children]])
            row["abiTypes"]={t:shape(t,set()) for t in type_names}
        row["interfaceHash"]=pin("interface",[row["qualified"],row["visibility"],sig,sem,row.get("abiTypes")]) if row["kind"]!="operation" else None
        row["version"]=pin("element-version",[uid,row["hash"],row["interfaceHash"],sem])
        if row["public"] and row["kind"] in ("function","type","abi","binding"):
            interface=put("interface",row["name"],uid,row["module"],None,row["interfaceHash"],
                          key="public",qualified=row["qualified"],public=True,definition=uid,
                          signature=sig,semantic=sem,interfaceHash=row["interfaceHash"])
            interface["version"]=pin("interface-version",[interface["id"],interface["hash"]])
            row["interface"]=interface["id"]
    edges=connect(model,plan,nodes,names)
    index={"format":"AURA.Core1.StructuralIndex/1","project":namespace,"requires":project["requires"],
           "catalogs":project["catalogs"],"abi":project["abi"],"entry":project["entry"],"nodes":nodes,"edges":edges}
    if lowering:
        attach_lowering(index,lowering)
    return index
