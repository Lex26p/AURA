"""Bounded reads, reference traversal and stable-ID diffs between admitted revisions."""
from collections import defaultdict, deque
from difflib import SequenceMatcher

from ai_common import identity, page, require
from ai_index import at


SUMMARY=("id","kind","name","qualified","module","parent","definition","public","hash","version",
         "bodyHash","interfaceHash","interface")
RELATIONS={"find","dependencies","dependents","calls","uses","references","transfers","writes","impact","operations"}


def compact(row,fields=None):
    return {k:row[k] for k in (fields if fields is not None else SUMMARY) if k in row}


def preview(value,part):
    """Do not inline unbounded operands, blocks, declarations or instantiations."""
    remaining=200
    def visit(v,path):
        nonlocal remaining
        remaining-=1
        if isinstance(v,(list,dict)):
            if len(v)>32 or remaining<len(v) or len(path)>12:
                return {"part":path,"total":len(v)}
            if isinstance(v,dict):
                return {k:visit(x,path+[k]) for k,x in v.items()}
            return [visit(x,path+[i]) for i,x in enumerate(v)]
        return v
    return visit(value,part)

def closure(index,start,reverse,depth):
    graph=defaultdict(set)
    for edge in index["edges"]:
        a,b=edge["source"],edge["target"]
        if reverse:
            a,b=b,a
        graph[a].add(b)
    seen={start}
    frontier=deque([(start,0)])
    matches=[]
    while frontier:
        current,d=frontier.popleft()
        if d<depth:
            for other in sorted(graph[current]-seen):
                seen.add(other)
                frontier.append((other,d+1))
                matches.append((other,d+1))
    return matches


def source_page(index,model,row,req,token):
    """One addressable source operation per row; nested operands link by stable ID."""
    if row["kind"]=="function":
        root=row["path"]+["body"]
        ids=[n for n in index["nodes"].values() if n.get("definition")==row["id"] and n["kind"]=="operation"]
        prefix=[]
    else:
        root=row["path"][:-len(row["sourcePath"])] if row["sourcePath"] else row["path"]
        prefix=row["sourcePath"]
        ids=[n for n in index["nodes"].values() if n.get("definition")==row["definition"] and n["kind"]=="operation"
             and n["sourcePath"][:len(prefix)]==prefix]
    by_path={tuple(n["sourcePath"]):n["id"] for n in ids}
    depth=req.get("depth")
    require(depth is None or type(depth) is int and depth>=0,"InvalidRequest","invalid source depth")
    def shallow(value,path):
        if path in by_path:
            return {"operation":by_path[path]}
        if isinstance(value,list):
            return [shallow(x,path+(i,)) for i,x in enumerate(value)]
        return value
    def describe(n):
        path=tuple(n["sourcePath"])
        raw=at(model,root+list(path))
        spelled=[raw[0],*[shallow(v,path+(i,)) for i,v in enumerate(raw[1:],1)]]
        return {"id":n["id"],"parent":n["parent"],"sourcePath":list(path),"blockPath":n["blockPath"],
                "source":preview(spelled,["source"])}
    selected=sorted((n for n in ids if depth is None or len(n["sourcePath"])-len(prefix)<=depth),
                    key=lambda n:n["sourcePath"])
    response=page(selected,req,token)
    response["items"]=[describe(n) for n in response["items"]]
    return response


def read(index,model,command,request,revision):
    # A Revision loads and verifies its source tree on first access.
    def source():
        return model() if callable(model) else model

    action=command.lower()
    nodes=index["nodes"]
    req=request
    token=[revision,action,{k:v for k,v in req.items() if k not in ("cursor","limit")}]
    fields=req.get("fields")
    require(fields is None or isinstance(fields,list) and all(isinstance(k,str) for k in fields),
            "InvalidRequest","fields must be an array of names")
    uid=req.get("id")
    if uid is not None:
        require(isinstance(uid,str) and uid in nodes,"UnknownID","unknown element",element=uid)
    if action=="get":
        require(uid is not None,"InvalidRequest","get needs id")
        row=nodes[uid]
        if "part" in req:
            part=req["part"]
            require(isinstance(part,list) and part and isinstance(part[0],str),"InvalidRequest","expected property path")
            value=at(source(),row["path"]) if part[0]=="source" and row["path"] is not None else row.get(part[0])
            for step in part[1:]:
                require(isinstance(value,dict) and isinstance(step,str) and step in value or
                        isinstance(value,list) and type(step) is int and 0<=step<len(value),
                        "InvalidRequest","unknown part",actual=part)
                value=value[step]
            require(value is not None,"InvalidRequest","unknown part",actual=part)
            if not isinstance(value,(list,dict)):
                return {"item":{"id":uid,"part":part,"value":value}}
            entries=list(value.items() if isinstance(value,dict) else enumerate(value))
            result=page(entries,req,token)
            result["items"]=[{"key":key,"value":preview(v,part+[key])} for key,v in result["items"]]
            return {"item":{"id":uid,"part":part,**result}}
        body=req.get("body",False)
        require(type(body) is bool,"InvalidRequest","body must be boolean")
        view=compact(row,fields if fields is not None else (*SUMMARY,"signature","semantic","sourcePath","blockPath","block","writes","origin","visibility","abiTypes"))
        result={k:preview(v,[k]) for k,v in view.items()}
        if row["kind"]=="operation" and (fields is None or "operands" in fields):
            children={tuple(n["path"]):n["id"] for n in nodes.values() if n.get("definition")==row["definition"]
                      and n["kind"]=="operation" and n["parent"]==uid}
            def operand(value,path):
                if path in children:
                    return {"operation":children[path]}
                if isinstance(value,list):
                    return [operand(v,path+(i,)) for i,v in enumerate(value)]
                return value
            obj=at(source(),row["path"])
            result["operands"]=[preview(operand(v,tuple(row["path"])+(i,)),["source",i])
                                for i,v in enumerate(obj[1:],1)] if len(obj)<=32 else {"part":["source"],"total":len(obj)}
        if body:
            require(row["kind"] in ("operation","function"),"InvalidRequest","body available on operations and functions")
            result["body"]=source_page(index,source(),row,req,token)
        # Dependencies are their own page, selected by Query. A count does not
        # copy an entire body or unbounded reverse reference list into Get.
        result["dependencyCount"]=len({e["target"] for e in index["edges"] if e["source"]==uid or e.get("operation")==uid})
        return {"item":result}
    relation=req.get("relation","find")
    require(action in ("query","inspect") and relation in RELATIONS,"InvalidRequest","unknown query",actual=relation)
    kind=req.get("kind")
    name=req.get("name")
    depth=req.get("depth",len(nodes) if relation=="impact" else 1)
    require(type(depth) is int and depth>=0,"InvalidRequest","depth must be nonnegative")
    selected=[]
    def use(row,**metadata):
        if kind is not None and row["kind"]!=kind or name is not None and name not in (row["name"],row["qualified"]):
            return
        if "module" in req and row["module"]!=req["module"]:
            return
        if "public" in req and row["public"]!=req["public"]:
            return
        selected.append({**{k:preview(v,[k]) for k,v in compact(row,fields).items()},**metadata})
    if action=="inspect" or relation=="find":
        for row in nodes.values():
            if uid and row["id"]!=uid:
                continue
            if action=="inspect" and not kind and row["kind"] not in ("module","type","function","interface","abi"):
                continue
            use(row)
    elif relation in ("dependencies","dependents","impact"):
        require(uid is not None,"InvalidRequest","id required")
        what=nodes[uid]
        start=what.get("definition",uid) if what["kind"]=="operation" else uid
        if relation=="dependencies" and what["kind"]=="operation":
            for target in sorted({e["target"] for e in index["edges"] if e.get("operation")==uid}):
                use(nodes[target],distance=1)
        else:
            matches=dict(closure(index,start,relation!="dependencies",depth))
            if relation=="impact":
                mode=req.get("mode","contract")
                require(mode in ("body","contract"),"InvalidRequest","impact mode must be body or contract")
                if mode=="body" and nodes[start]["kind"]=="function":
                    matches={t:1 for t in matches if nodes[t]["kind"]=="specialization" and nodes[t]["definition"]==start}
                matches[start]=0
                modules={nodes[t]["module"] for t in matches if nodes[t]["module"]}
                for mid in modules:
                    matches.setdefault(mid,1)
            for target,dist in matches.items():
                use(nodes[target],distance=dist)
    elif relation in ("calls","references","uses"):
        require(uid is not None,"InvalidRequest","id required")
        seen=set()
        for edge in index["edges"]:
            if edge["target"]!=uid or relation=="calls" and edge["kind"]!="call":
                continue
            ref=edge.get("operation",edge["source"])
            key=(ref,edge["kind"]) if relation=="references" else (ref,)
            if key not in seen:
                use(nodes[ref],relation=edge["kind"],source=edge["source"],target=uid)
                seen.add(key)
    else:
        for row in nodes.values():
            if row["kind"]!="operation" or uid and row["definition"]!=uid:
                continue
            if relation=="transfers" and not any(
                    f.get("moves") or f.get("transfer") or f.get("opcode") in ("move","take","take.variant")
                    for f in row["semantic"]["instances"].values()):
                continue
            if relation=="writes" and (not row["writes"] or "place" in req and req["place"] not in row["writes"]):
                continue
            use(row)
    result=page(selected,req,token)
    if action=="inspect":
        result.update(project=index["project"],entry=index["entry"],abi=index["abi"],requires=index["requires"],
                      catalogs=index["catalogs"])
    if relation=="impact":
        result["product"]=index["project"]
    return result


def semantics(row):
    """Group semantic decisions by contract aspect; source coordinates are excluded."""
    sem=row.get("semantic",{})
    if "instances" not in sem:
        return sem
    by_aspect=defaultdict(dict)
    for inst,f in sem["instances"].items():
        for k,v in f.items():
            aspect={"parameterModes":"ownership","resultMode":"ownership","moves":"ownership","transfer":"ownership",
                    "lifetimeBasis":"lifetime","checkedAccess":"lifetime","scope":"lifetime","guard":"access",
                    "atomic":"ordering","directEffects":"effects","targetDefinition":"target","opcode":"lowering"}.get(k,k)
            by_aspect[aspect].setdefault(inst,{})[k]=v
    return dict(by_aspect)


def edge_snapshot(index):
    # Source positions shift when statements are inserted. Compare references
    # using the retained occurrence plus the path relative to that occurrence.
    out={}
    for e in index["edges"]:
        value=dict(e)
        if "path" in value:
            row=index["nodes"][e.get("operation",e["source"])]
            prefix=row.get("path") or []
            if value["path"][:len(prefix)]==prefix:
                value["path"]=value["path"][len(prefix):]
        out[(value["source"],value["target"],value["kind"],value.get("operation",""),
             tuple(value.get("path",())),value.get("token",""),value.get("segment",-1))]=value
    return out


def diff(old,new):
    require(old["project"]==new["project"],"RevisionConflict","different project")
    a,b=old["nodes"],new["nodes"]
    # Insertions can shift every subsequent JSON index. Only compare the
    # relative order of *retained* siblings which still occupy the same block.
    def siblings(nodes,other):
        groups=defaultdict(list)
        for uid,n in nodes.items():
            if n["kind"]!="operation" or uid not in other:
                continue
            o=other[uid]
            key=(n["parent"],n["block"]["id"])
            if key==(o["parent"],o["block"]["id"]):
                groups[key].append((n["sourcePath"],uid))
        return {k:[uid for _,uid in sorted(group)] for k,group in groups.items()}
    left,right=siblings(a,b),siblings(b,a)
    reordered=set()
    for key,previous in left.items():
        following=right[key]
        if previous!=following:
            for tag,i,j,_,_ in SequenceMatcher(None,previous,following,autojunk=False).get_opcodes():
                if tag!="equal":
                    reordered.update(previous[i:j])
    added=sorted(b.keys()-a.keys())
    removed=sorted(a.keys()-b.keys())
    changed=[]
    semantic=[]
    touched=set(added+removed)
    for uid in sorted(a.keys()&b.keys()):
        x,y=a[uid],b[uid]
        aspects=[label for key,label in (("name","rename"),("parent","move"),("signature","signature"),
                                          ("visibility","visibility"),("bodyHash","body"),("interfaceHash","interface"))
                 if x.get(key)!=y.get(key)]
        if uid in reordered or x.get("block")!=y.get("block"):
            aspects.append("control")
            semantic.append({"id":uid,"aspect":"control","before":{"block":x.get("block"),"position":x["sourcePath"]},
                             "after":{"block":y.get("block"),"position":y["sourcePath"]}})
        if x["hash"]!=y["hash"] and not aspects:
            aspects.append("content")
        if x.get("semantic")!=y.get("semantic"):
            before,after=semantics(x),semantics(y)
            for key in sorted(before.keys()|after.keys()):
                if before.get(key)!=after.get(key):
                    semantic.append({"id":uid,"aspect":key,"before":before.get(key),"after":after.get(key)})
            aspects.append("semantic")
        if aspects:
            changed.append({"id":uid,"kind":y["kind"],"aspects":aspects,"before":x["version"],"after":y["version"]})
            touched.add(uid)
    former,latter=edge_snapshot(old),edge_snapshot(new)
    links=[{"change":flag,**source[key]} for flag,source,other in (("remove",former,latter),("add",latter,former))
           for key in sorted(source.keys()-other.keys(),key=repr)]
    def kind_ids(kind):
        return sorted(uid for uid in touched if (b.get(uid) or a[uid])["kind"]==kind)
    impactful={uid for uid in touched if (b.get(uid) or a[uid])["kind"] in ("function","specialization","type","field","variant","abi","binding")}
    for item in changed:
        uid=item["id"]
        if uid in impactful and ("interface" in item["aspects"] or b[uid]["kind"] not in ("function","specialization")):
            impactful.update(target for target,_ in closure(new,uid,True,len(b)))
    return {"added":added,"removed":removed,"changed":changed,"semantic":semantic,"edges":links,
            "operations":kind_ids("operation"),"interfaces":kind_ids("interface"),
            "specializations":kind_ids("specialization"),"impact":sorted(impactful),
            "capabilities":[] if old["requires"]==new["requires"] else [{"before":old["requires"],"after":new["requires"]}]}
