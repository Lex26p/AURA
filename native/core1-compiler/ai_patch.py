"""Typed edits on a private CJ1 candidate. Publication is the revision store's job."""
from copy import deepcopy
from collections import defaultdict
import re

from ai_common import require, reject
from ai_index import pin
from publication import canonical, digest


COLLECTION = {"module":"modules", "function":"functions", "type":"types",
              "field":"fields", "variant":"variants"}
PARENT = {"module":"project", "function":"module", "type":"module", "field":"type", "variant":"type"}
SIGNATURE = {"params", "result", "typeParams", "witnessParams", "borrows"}
OPTIONS = {"add":{"kind","value","as"}, "remove":set(), "rename":{"name","updateReferences"},
           "move":{"to"}, "signature":{"value"}, "visibility":{"value"}, "fieldType":{"value"},
           "replace":{"value","as"}, "insert":{"value","after","block","as"},
           "argument":{"index","value"}, "block":{"block","value"}, "capabilities":{"value"},
           "acknowledge":set()}


def identifier(value):
    require(isinstance(value,str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}",value),
            "InvalidPatch","expected a CJ1 identifier",actual=value)
    return value


def operation(value):
    return isinstance(value,list) and bool(value) and isinstance(value[0],str)


def get(root,path):
    for part in path:
        root=root[part]
    return root


def containers(value,path=()):
    if isinstance(value,(list,dict)):
        yield path,value
        for key,child in (enumerate(value) if isinstance(value,list) else value.items()):
            yield from containers(child,(*path,key))


def spelling(ref,text,previous,replacement):
    """Only the token or component resolved by the index can change."""
    if not isinstance(text,str):
        return text
    if "segment" in ref:
        parts=text.split(".")
        i=ref["segment"]
        if 0<=i<len(parts) and parts[i]==previous:
            parts[i]=replacement
        return ".".join(parts)
    if "token" in ref:
        return re.sub(r"[A-Za-z][A-Za-z0-9_]*",
                      lambda m:replacement if m[0]==previous else m[0],text)
    return replacement if text==previous else text


def block_of(kind,value,selector):
    if kind=="function" and selector=="body":
        return value["body"]
    require(kind=="operation" and operation(value),"InvalidPatch","target has no such control block")
    op=value[0]
    tables={"if":{"then":2,"else":3},"while":{"body":2}}
    if op in ("with.tryLock","channel.send","channel.receive","try.push"):
        success=len(value)-2
        tables[op]={"then":success,"success":success,"else":success+1,"failure":success+1}
        if op=="with.tryLock":
            tables[op]["body"]=success
    if op=="match" and selector.startswith("case:") and len(value)>2:
        arms=[arm[-1] for arm in value[2] if arm[0]==selector[5:]]
        require(len(arms)==1,"InvalidPatch","unknown match variant",actual=selector[5:])
        return arms[0]
    if op in ("with.lock","with.read","with.loan","with.elem","with.slice","unsafe") and selector=="body":
        return value[-1]
    key=tables.get(op,{}).get(selector)
    require(key is not None and key<len(value) and isinstance(value[key],list),
            "InvalidPatch","unknown control block",actual=[op,selector])
    return value[key]


def replace_block(group,values):
    # Only carry an old occurrence when the matching statements are unambiguous.
    # Inserting one of several identical statements through 'insert' preserves
    # all existing anchors explicitly, even where a whole-block edit cannot.
    old=defaultdict(list)
    new=defaultdict(list)
    for i,statement in enumerate(group):
        old[canonical(statement)].append(i)
    for i,statement in enumerate(values):
        new[canonical(statement)].append(i)
    for statement,positions in new.items():
        previous=old.get(statement,[])
        if len(previous)==len(positions)==1 or previous==positions:
            for before,after in zip(previous,positions):
                values[after]=group[before]
    group[:]=values


class Candidate:
    def __init__(self,model,index,changes,frozen,retired,visibility,seed):
        self.model=deepcopy(model)
        self.rows=dict(index["nodes"])
        self.project=index["project"]
        self.seed=digest(canonical([seed,changes]))
        self.next_id=0
        self.retired=set(retired)
        self.visible=dict(visibility or {})
        self.aliases={}
        self.locations=None
        self.objects={}
        self.original={}
        for key,row in self.rows.items():
            path=row.get("path")
            if path is not None:
                self.objects[key]=get(self.model,path)
                self.original[key]=get(model,path)
        self.frozen={key:canonical(self.objects[key]) for key in frozen}
        self.references={}
        for edge in index["edges"]:
            path=edge.get("path")
            if path:
                holder=get(self.model,path[:-1])
                self.references.setdefault(edge["target"],[]).append((holder,path[-1],edge))

    def paths(self):
        if self.locations is None:
            self.locations={id(obj):p for p,obj in containers(self.model)}
        return self.locations

    def resolve(self,key):
        require(isinstance(key,str),"InvalidPatch","expected target ID",actual=key)
        key=self.aliases.get(key,key)
        if key not in self.rows:
            code="StaleID" if key in self.retired else "UnknownID"
            reason="unknown or retired element" if key.startswith(self.project+":") else "outside project namespace"
            reject(code,reason,element=key)
        require(key in self.objects,"InvalidPatch","derived element is read-only",element=key)
        obj=self.objects[key]
        require(id(obj) in self.paths(),"StaleID","element removed by earlier edit",element=key)
        return key,self.rows[key],obj

    def guard(self,key,row,edit):
        expect=edit.get("expect",{})
        require(isinstance(expect,dict) and set(expect)<={"hash","version","parent","type","kind"},
                "InvalidPatch","unknown guard",element=key)
        for name,want in expect.items():
            require(want is not None,"InvalidPatch","empty guard",element=key)
            actual=row.get(name)
            if name=="type":
                signature=row.get("signature",{})
                actual=signature.get("type",signature.get("result")) if isinstance(signature,dict) else None
                if row["kind"]=="operation":
                    types={v.get("result") for v in row.get("semantic",{}).get("instances",{}).values()}
                    actual=next(iter(types)) if len(types)==1 else sorted(t for t in types if t)
            if name=="parent":
                want=self.aliases.get(want,want) if isinstance(want,str) else want
            require(actual==want,"StaleID","precondition failed: "+name,element=key,expected=want,actual=actual)

    def new(self,kind,value,parent,alias=None):
        self.next_id+=1
        raw=canonical([self.seed,self.next_id,kind,parent])
        key=self.project+":"+kind+":"+digest(raw)[7:31]
        require(key not in self.rows and key not in self.retired,"InvalidPatch","duplicate identity",element=key)
        if alias is not None:
            tag="$"+identifier(alias)
            require(tag not in self.aliases,"InvalidPatch","duplicate transaction alias",element=tag)
            self.aliases[tag]=key
        name=value["id"] if isinstance(value,dict) else value[0]
        self.rows[key]={"id":key,"kind":kind,"name":name,"parent":parent,"hash":pin("cj1-element",value)}
        self.objects[key]=value

    def add(self,key,row,obj,edit):
        kind=edit.get("kind")
        require(isinstance(kind,str) and PARENT.get(kind)==row["kind"],"InvalidPatch","wrong parent for new element",
                element=key,expected=PARENT.get(kind) if isinstance(kind,str) else None,actual=row["kind"])
        owner=self.model if kind=="module" else obj
        collection=owner.get(COLLECTION[kind])
        require(isinstance(collection,list),"InvalidPatch","parent has no such collection",element=key)
        value=deepcopy(edit.get("value"))
        if kind in ("field","variant"):
            require(isinstance(value,list) and len(value)==2 and isinstance(value[1],str),
                    "InvalidPatch","expected [name,type]",element=key)
            name=identifier(value[0])
        else:
            require(isinstance(value,dict),"InvalidPatch","expected declaration",element=key)
            name=identifier(value.get("id"))
            if kind=="module":
                require(all(isinstance(value.get(prop),list) for prop in ("types","functions")),
                        "InvalidPatch","module needs type and function lists",element=key)
        require(all((v["id"] if isinstance(v,dict) else v[0])!=name for v in collection),
                "InvalidPatch","duplicate declaration",element=key,actual=name)
        collection.append(value)
        self.new(kind,value,key,edit.get("as"))

    def bindings(self,key):
        seen=set()
        for holder,slot,edge in self.references.get(key,[]):
            site=id(holder),slot,edge.get("segment"),edge.get("token")
            if site not in seen and id(holder) in self.paths():
                seen.add(site)
                yield holder,slot,edge

    def rename(self,key,row,obj,edit):
        require(row["kind"] in COLLECTION,"InvalidPatch","rename requires declaration",element=key)
        name=identifier(edit.get("name"))
        where="id" if isinstance(obj,dict) else 0
        old=obj[where]
        update=edit.get("updateReferences",True)
        require(type(update) is bool,"InvalidPatch","updateReferences must be boolean",element=key)
        for holder,slot,edge in self.bindings(key):
            current=holder[slot]
            new=spelling(edge,current,old,name)
            if new!=current:
                require(update,"DependencyConflict","rename would leave a resolved reference",element=key,
                        dependencies=[edge["source"]])
                holder[slot]=new
        obj[where]=name

    def move(self,key,row,obj,edit):
        dest,owner,module=self.resolve(edit.get("to"))
        kind=row["kind"]
        require(kind in ("function","type") and owner["kind"]=="module","InvalidPatch",
                "move requires a definition and destination module",element=key)
        path=self.paths()[id(obj)]
        previous=get(self.model,path[:2])["id"]
        collection=get(self.model,path[:-1])
        require(collection is not module[COLLECTION[kind]],"InvalidPatch","already in destination",element=key)
        require(all(f["id"]!=obj["id"] for f in module[COLLECTION[kind]]),
                "InvalidPatch","conflicting destination name",element=dest)
        collection.pop(path[-1])
        module[COLLECTION[kind]].append(obj)
        if kind=="function" and self.model["project"]["entry"]==previous+"."+obj["id"]:
            self.model["project"]["entry"]=module["id"]+"."+obj["id"]

    def change(self,edit):
        require(isinstance(edit,dict) and isinstance(edit.get("op"),str) and edit["op"] in OPTIONS,
                "InvalidPatch","unknown edit")
        op=edit["op"]
        require(set(edit)<=OPTIONS[op]|{"op","target","expect"},"InvalidPatch","unknown edit option",actual=op)
        key,row,obj=self.resolve(edit.get("target"))
        kind=row["kind"]
        self.guard(key,row,edit)
        path=self.paths()[id(obj)]
        value=deepcopy(edit.get("value"))
        if op=="add":
            self.add(key,row,obj,edit)
        elif op=="rename":
            self.rename(key,row,obj,edit)
        elif op=="move":
            self.move(key,row,obj,edit)
        elif op in ("remove","replace"):
            container=get(self.model,path[:-1])
            require(isinstance(container,list) and type(path[-1]) is int and
                    (kind in COLLECTION or kind=="operation"),"InvalidPatch","element cannot be removed",element=key)
            if op=="remove":
                require(kind!="operation" or not operation(container),"InvalidPatch","replace a required operand",element=key)
                del container[path[-1]]
            else:
                require(kind=="operation" and operation(value),"InvalidPatch","expected replacement operation",element=key)
                container[path[-1]]=value
                self.new(kind,value,row["parent"],edit.get("as"))
        elif op=="signature":
            require(kind=="function" and isinstance(value,dict) and bool(value) and set(value)<=SIGNATURE,
                    "InvalidPatch","unknown signature field",element=key)
            obj.update(value)
        elif op=="fieldType":
            require(kind in ("field","variant") and isinstance(value,str),"InvalidPatch","expected member type",element=key)
            obj[1]=value
        elif op=="visibility":
            require(kind in ("type","function") and value in ("public","private"),
                    "InvalidPatch","invalid visibility",element=key)
            self.visible[key]=value
        elif op=="argument":
            i=edit.get("index")
            require(kind=="operation" and type(i) is int and 0<=i<len(obj)-1 and "value" in edit,
                    "InvalidPatch","invalid operand",element=key,actual=i)
            obj[i+1]=value
        elif op in ("block","insert"):
            selector=edit.get("block","body")
            require(isinstance(selector,str),"InvalidPatch","invalid block selector",element=key)
            if op=="insert" and "after" in edit:
                group=get(self.model,path[:-1])
                require("block" not in edit and type(edit["after"]) is bool and kind=="operation" and
                        isinstance(group,list) and not operation(group),"InvalidPatch","expected sibling statement",element=key)
                position=path[-1]+int(edit["after"])
                parent=row["parent"]
            else:
                group=block_of(kind,obj,selector)
                position=len(group)
                parent=key
            if op=="block":
                require(isinstance(value,list) and all(operation(v) for v in value),
                        "InvalidPatch","expected statement block",element=key)
                replace_block(group,value)
            else:
                require(operation(value),"InvalidPatch","expected statement",element=key)
                group.insert(position,value)
                self.new("operation",value,parent,edit.get("as"))
        elif op=="capabilities":
            require(kind=="project" and isinstance(value,dict) and set(value)=={"requires","catalogs"},
                    "InvalidPatch","expected capability declaration",element=key)
            obj.update(value)
        elif op=="acknowledge":
            require(key in self.original and "hash" in edit.get("expect",{}),"InvalidPatch",
                    "acknowledgement requires the accepted client hash",element=key)
        self.locations=None

    def finish(self):
        live=self.paths()
        private=[key for key,vis in self.visible.items() if vis=="private" and key in self.objects and
                 self.rows[key]["kind"]=="function" and id(self.objects[key]) in live]
        if private:
            # Foreign declarations bind in project scope, even across modules.
            # A later edit may create a binding or move the exported function.
            exports=set()
            for module in self.model["modules"]:
                foreign=module.get("foreign")
                if isinstance(foreign,dict) and isinstance(foreign.get("bindings"),list):
                    exports.update(b["function"] for b in foreign["bindings"]
                                   if isinstance(b,dict) and isinstance(b.get("function"),str))
            for key in private:
                fn=self.objects[key]
                module=get(self.model,live[id(fn)][:2])
                require(fn["id"] not in exports and self.model["project"]["entry"]!=module["id"]+"."+fn["id"],
                        "DependencyConflict","entry or exported binding is public",element=key)
        for key,original in self.frozen.items():
            obj=self.objects[key]
            require(id(obj) in live and canonical(obj)==original,"DependencyConflict","pinned external module",
                    element=key)
        for key,obj in self.objects.items():
            if id(obj) in live or key not in self.original:
                continue
            row=self.rows[key]
            if row["kind"] not in COLLECTION:
                continue
            name=obj["id"] if isinstance(obj,dict) else obj[0]
            for holder,slot,edge in self.bindings(key):
                current=holder[slot]
                if spelling(edge,current,name,"$deleted")!=current:
                    reject("DependencyConflict","removed declaration still in use",element=key,
                           dependencies=[edge["source"]],operation=edge.get("operation"))
        anchors={live[id(obj)]:key for key,obj in self.objects.items() if id(obj) in live}
        return self.model,anchors,{k:v for k,v in self.visible.items() if k in self.objects and id(self.objects[k]) in live}


def apply_patch(model,index,edits,*,frozen_modules=(),retired=(),visibility=None,seed=""):
    require(isinstance(edits,list) and bool(edits),"InvalidPatch","nonempty change list required")
    candidate=Candidate(model,index,edits,frozen_modules,retired,visibility,seed)
    for edit in edits:
        candidate.change(edit)
    return candidate.finish()


def check_renamed_members(before,after,edits):
    """A retained projection may not silently select a namesake on a different type."""
    old,new=before["nodes"],after["nodes"]
    renamed={e["target"] for e in edits if e["op"]=="rename" and e["target"] in old and e["target"] in new and
             old[e["target"]]["kind"] in ("field","variant") and old[e["target"]]["name"]!=new[e["target"]]["name"]}
    if not renamed:
        return

    def site(edge,nodes):
        op=edge.get("operation")
        if op is None or "path" not in edge:
            return None
        # Using a relative slot keeps the correspondence through a module move,
        # a sibling insertion or an enclosing block's change of position.
        relative=tuple(edge["path"][len(nodes[op]["path"]):])
        return op,relative,edge.get("segment"),edge["kind"]

    results=defaultdict(set)
    for edge in after["edges"]:
        if edge["kind"] in ("field","variant"):
            results[site(edge,new)].add(edge["target"])
    for edge in before["edges"]:
        target=edge["target"]
        if target not in renamed:
            continue
        slot=site(edge,old)
        if slot is None:
            continue
        for actual in results.get(slot,()):
            if actual!=target and new[actual]["name"]==new[target]["name"]:
                reject("DependencyConflict","rename would rebind a retained member projection",
                       element=target,definition=edge["source"],operation=edge["operation"],
                       expected=target,actual=actual,dependencies=[actual])


def check_contracts(old_index,new_index,edits):
    """Every retained, unchanged client of a changed public contract must opt in."""
    check_renamed_members(old_index,new_index,edits)
    old,new=old_index["nodes"],new_index["nodes"]
    ack={e["target"] for e in edits if e["op"]=="acknowledge"}
    for key,row in old.items():
        if row["kind"] not in ("function","type") or not row["public"] or key not in new:
            continue
        if row["interfaceHash"]==new[key]["interfaceHash"]:
            continue
        clients={e["source"] for e in old_index["edges"] if e["target"]==key and e["source"]!=key}
        blocked=sorted(c for c in clients if c in new and c in old and old[c]["kind"] in ("function","type","binding","abi") and
                       old[c]["hash"]==new[c]["hash"] and c not in ack)
        require(not blocked,"DependencyConflict","public contract changed for unchanged clients",
                element=key,dependencies=blocked,expected=row["interfaceHash"],actual=new[key]["interfaceHash"])
