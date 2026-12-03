"""Resolved reference sites and dependency projection for structural Core1."""
from collections import defaultdict
import re

from ai_index import at


IDENT=re.compile(r"[A-Za-z][A-Za-z0-9_]*")
TYPE_SELECTOR={"record","variant","as","as.ok","sizeof","alignof","offsetof","int","empty","loan","abi.bits","bank.new"}
WRITES={"set","put","push","pop","remove","replace","take","drop","reserve","reserve.result",
        "try.push","store.ref","raw.write","static.write","channel.receive","channel.send","bank.swap"}


def connect(model,plan,nodes,names):
    from machine_ops import DEVICE
    from region_platform import OPS
    edges={}
    by_name=defaultdict(dict)
    by_path={tuple(n["path"]):n for n in nodes.values() if n["path"] is not None}
    by_fn=defaultdict(list)
    for uid,n in nodes.items():
        if n["kind"] not in ("operation","field","variant"):
            by_name[n["kind"]][n["name"]]=uid
        if n["kind"]=="operation":
            by_fn[n["definition"]].append(n)
    by_type=by_name["type"]
    functions=by_name["function"]
    declared={name:at(model,nodes[uid]["path"]) for name,uid in by_type.items()}
    layout={**declared,**plan.get("types",{})}
    def edge(src,dst,kind,path=None,op=None,**selector):
        if not dst:
            return
        record={"source":src,"target":dst,"kind":kind}
        if path is not None:
            record["path"]=list(path)
        if op:
            record["operation"]=op
        record.update(selector)
        edges[src,dst,kind,tuple(path) if path is not None else None,op,tuple(selector.items())]=record

    def type_refs(src,typ,path=None,op=None,kind="type"):
        if isinstance(typ,str):
            for token in IDENT.findall(typ):
                dest=by_type.get(token) or by_name["abi"].get(token)
                if dest:
                    edge(src,dest,kind,path,op,**({"token":token} if path is not None else {}))

    module_of=lambda uid:nodes[uid]["module"]
    def member(typ,key,group="fields"):
        if not isinstance(typ,str) or not isinstance(key,str):
            return None,None
        definition=by_type.get(typ) or by_type.get(typ.split("<",1)[0])
        if not definition:
            return None,None
        declaration=layout.get(typ,layout.get(typ.split("<",1)[0],{}))
        t=dict(declaration.get(group,[])).get(key)
        category="field" if group=="fields" else "variant"
        return names.get((category,nodes[definition]["qualified"]+"."+key)),t

    root=next(n for n in nodes.values() if n["kind"]=="project")["id"]
    entry=model["project"]["entry"]
    entry_id=names.get(("function",entry))
    if entry_id:
        edge(root,entry_id,"entry",("project","entry"),segment=1)
        edge(root,module_of(entry_id),"entry-module",("project","entry"),segment=0)
    for uid,n in nodes.items():
        p=n["path"]
        kind=n["kind"]
        if kind=="module":
            edge(root,uid,"module-import")
        if n["public"] and kind in ("function","type","abi","binding"):
            edge(root,uid,"public-interface")
        if kind=="interface":
            edge(uid,n["definition"],"interface-of")
        if kind=="specialization":
            edge(uid,n["definition"],"template")
            for t in n["signature"]["arguments"]:
                type_refs(uid,t,kind="type-argument")
            for w in n["signature"]["witnesses"]:
                edge(uid,functions.get(w),"witness")
        if kind in ("field","variant"):
            t=n["signature"]["type"]
            edge(n["parent"],uid,"member")
            type_refs(uid,t,p+[1])
            type_refs(n["parent"],t,p+[1],kind="layout")
        if kind in ("mutex","channel","atomic"):
            obj=at(model,p)
            key=1 if isinstance(obj,list) else "value"
            type_refs(uid,obj[key],p+[key])
        if kind=="abi":
            obj=n["signature"]
            for i,t in enumerate(obj["params"]):
                type_refs(uid,t,p+["params",i],kind="abi")
            type_refs(uid,obj["result"],p+["result"],kind="abi")
        if kind=="binding":
            obj=n["signature"]
            edge(uid,by_name["abi"].get(obj["signature"]),"abi",p+["signature"])
            if "function" in obj:
                edge(uid,functions.get(obj["function"]),"export",p+["function"])
        if kind!="function":
            continue
        fn=at(model,p)
        for group in ("params","locals"):
            for i,(_,typ,*_) in enumerate(fn[group]):
                type_refs(uid,typ,p+[group,i,1])
        type_refs(uid,fn["result"],p+["result"])
        for i,(_,params,result) in enumerate(fn.get("witnessParams",[])):
            for j,typ in enumerate(params):
                type_refs(uid,typ,p+["witnessParams",i,1,j],kind="constraint")
            type_refs(uid,result,p+["witnessParams",i,2],kind="constraint")
        # Raw CJ1 token roles establish rename sites; R16 supplies the nominal
        # type of normalized operands and proof of each specialization target.
        ops=by_fn[uid]
        op_at={tuple(item["sourcePath"]):item for item in ops}
        lexical={r[0]:r[1] for r in fn["params"]+fn["locals"]}
        scopes={}

        def outer_vars(path):
            env=lexical
            for length in range(1,len(path)+1):
                env=scopes.get(path[:length],env)
            return env

        def resolve_place(value,env,argpath,op_id):
            if not isinstance(value,str):
                return None
            base,*tail=value.split(".")
            typ=env.get(base)
            for i,key in enumerate(tail,1):
                dest,typ=member(typ,key)
                edge(uid,dest,"field",argpath,op_id,segment=i)
            return typ

        for item in sorted(ops,key=lambda r:r["sourcePath"]):
            sp=tuple(item["sourcePath"])
            path=tuple(item["path"])
            op_id=item["id"]
            obj=at(model,path)
            code=obj[0]
            env=outer_vars(sp)
            def target(k):
                return obj[k] if k<len(obj) else None
            def operand_type(i):
                node=op_at.get(sp+(i,))
                if node:
                    facts=node["semantic"]["instances"].values()
                    value=next((o["result"] for o in facts),None)
                    if value:
                        return value
                    child=target(i)
                    if isinstance(child,list) and len(child)>1 and child[0] in ("record","variant","as","loan"):
                        return child[1]
                return resolve_place(target(i),env,path+(i,),op_id)
            if code in ("call","apply","workers.run","irq.bind"):
                pos=2 if code in ("workers.run","irq.bind") else 1
                ref=target(pos)
                edge(uid,functions.get(ref) if isinstance(ref,str) else None,"call",path+(pos,),op_id)
            if code=="apply" and len(obj)>3:
                for i,typ in enumerate(obj[2]):
                    type_refs(uid,typ,path+(2,i),op_id,kind="type-argument")
                for i,w in enumerate(obj[3]):
                    edge(uid,functions.get(w),"witness",path+(3,i),op_id)
            elif code in TYPE_SELECTOR:
                type_refs(uid,target(1),path+(1,),op_id)
            if code in ("field","member","is","payload","take.variant","variant","offsetof"):
                category="fields" if code in ("field","member","offsetof") else "variants"
                typ=target(1) if code in ("variant","offsetof") else operand_type(1)
                destination,_=member(typ,target(2),category)
                edge(uid,destination,"field" if category=="fields" else "variant",path+(2,),op_id)
            if code=="match" and isinstance(target(2),list):
                typ=operand_type(1)
                for j,arm in enumerate(obj[2]):
                    dest,_=member(typ,arm[0],"variants")
                    edge(uid,dest,"variant",path+(2,j,0),op_id)
            place_keys=[]
            if code in WRITES and len(obj)>1:
                place_keys.append(1)
                if code in ("channel.receive","channel.send","try.push") and len(obj)>3:
                    place_keys.extend([2,3])
            if code.startswith("atomic.") and code!="atomic.load":
                place_keys.append(1)
            descriptors=OPS[code][1].split() if code in OPS else DEVICE[code][1] if code in DEVICE else []
            place_keys.extend(i for i,desc in enumerate(descriptors,1) if desc.endswith("!"))
            if code in ("call","apply") and isinstance(target(1),str) and target(1) in functions:
                params=nodes[functions[target(1)]]["signature"]["params"]
                first=2 if code=="call" else 4
                place_keys.extend(first+i for i,binding in enumerate(params) if len(binding)==3)
            writes=[obj[i] for i in sorted(set(place_keys)) if i<len(obj)]
            for fact in item["semantic"]["instances"].values():
                for move in fact.get("moves",[]):
                    if move["from"] not in writes:
                        writes.append(move["from"])
            item["writes"]=writes
            for i,v in enumerate(obj[1:],1):
                endpoint=i==1 and (code.startswith(("atomic.","channel.")) or code in ("with.lock","with.read","with.tryLock"))
                if not endpoint and isinstance(v,str) and "." in v and v.split(".")[0] in env:
                    resolve_place(v,env,path+(i,),op_id)
            if code.startswith(("atomic.","channel.")) or code in ("with.lock","with.read","with.tryLock"):
                k="atomic" if code.startswith("atomic.") else "channel" if code.startswith("channel.") else "mutex"
                dest=names.get((k,target(1)))
                if dest:
                    edge(uid,dest,k,path+(1,),op_id,segment=1)
                    edge(uid,module_of(dest),"endpoint-module",path+(1,),op_id,segment=0)
            if code in ("static.read","static.write"):
                edge(uid,by_name["constant"].get(target(1)) or by_name["static"].get(target(1)),
                     "static",path+(1,),op_id)
            if code=="fn.addr":
                edge(uid,by_name["binding"].get(target(1)),"abi",path+(1,),op_id)
            if code=="fn.null":
                edge(uid,by_name["abi"].get(target(1)),"abi",path+(1,),op_id)
            if code in ("with.elem","with.slice","with.loan","with.lock","with.read","with.tryLock"):
                if code in ("with.elem","with.slice"):
                    base=operand_type(1)
                    t=layout.get(base,{}).get("element")
                    if t and code=="with.slice":
                        t="Slice<"+t+">"
                    alias=obj[-2]
                    start=len(obj)-1
                elif code=="with.loan":
                    alias,t,start=target(1),operand_type(2),3
                else:
                    alias=obj[2]
                    mutex=names.get(("mutex",obj[1]))
                    t=nodes[mutex]["signature"]["value"] if mutex else None
                    start=3
                if t and isinstance(alias,str):
                    scopes[sp+(start,)]={**env,alias:t}
            for instance,fact in item["semantic"]["instances"].items():
                if "targetDefinition" in fact:
                    callee=names.get(("function",fact["targetDefinition"]))
                    # wcall is a formal witness name. Only its chosen binding
                    # site (in apply) changes when renaming the implementation.
                    edge(uid,callee,"call",op=op_id)
                    edge(uid,callee,"effect",op=op_id)
                    edge(uid,callee,"ownership",op=op_id)
                if "target" in fact and fact["target"] in by_name["specialization"]:
                    edge(uid,by_name["specialization"][fact["target"]],"specialization",op=op_id)
                type_refs(uid,fact.get("result"),op=op_id)
                for v in fact.get("inputs",[]):
                    type_refs(uid,v["type"],op=op_id)
    # The structured profiles import globally unique definitions through the
    # resolved project roster. Preserve the actual cross-module uses.
    for r in tuple(edges.values()):
        a,b=module_of(r["source"]),module_of(r["target"])
        if a and b and a!=b:
            edge(a,b,"module-use")
    return list(edges.values())


def cycle_route(index):
    """Return one cycle of by-value component types, excluding indirections."""
    adjacent=defaultdict(set)
    for edge in index["edges"]:
        if edge["kind"]=="layout":
            path=edge.get("path")
            # Exclude pointer-like containers whose pointee does not contribute
            # a by-value recursion. The compiler remains the admission authority.
            source=index["nodes"][edge["source"]]["signature"]
            if path:
                typ=source[path[-3]][path[-2]][1]
                if typ.startswith(("Ref<","Mut<","Raw<","Vec<","Slice<","Descriptor<")):
                    continue
            adjacent[edge["source"]].add(edge["target"])
    done=set()
    for start in sorted(adjacent):
        if start in done:
            continue
        stack=[(start,iter(sorted(adjacent[start])))]
        active={start:0}
        while stack:
            current,children=stack[-1]
            target=next(children,None)
            if target is None:
                done.add(current)
                del active[current]
                stack.pop()
            elif target in active:
                return [x for x,_ in stack[active[target]:]]+[target]
            elif target not in done:
                active[target]=len(stack)
                stack.append((target,iter(sorted(adjacent[target]))))
    return []
