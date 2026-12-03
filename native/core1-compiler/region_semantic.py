"""Lifetime admission for memory-regions/1. A loan records its backing place and byte interval."""
from dataclasses import dataclass, replace

from data_layout import PTRDIFF_MAX, describe, layout
from data_ownership import OwnedBody, is_place, overlaps, place_path
from frontend import array, name, require
from structured_semantic import demand, key
from region_platform import bit_valid


def region_layout(program, t, active):
    from region_platform import layout as platform_layout
    if t.startswith(("Ref<","Mut<")) and t.endswith(">"):
        element=t[4:-1]
        target=program.layout(element,active)
        demand(target["copy"] and not target.get("borrowed"),"InvalidReferent",element)
        return describe("reference",24,8,True,element=element,mutable=t.startswith("Mut<"),borrowed=True)
    if t.startswith("Raw<") and t.endswith(">"):
        program.layout(t[4:-1],active)
    special=platform_layout(t)
    if special is not None:
        return special
    desc=layout(program,t,active)
    children=([desc["element"]] if "element" in desc else
              [part for _,part in desc.get("fields",desc.get("variants",[]))])
    if any(program.types[c].get("borrowed") for c in children):
        demand(desc["kind"]=="record" and desc["copy"] and desc["representation"]=="native",
               "BorrowedStorage",t)
        desc["borrowed"]=True
    return desc


@dataclass(frozen=True)
class Loan:
    origin:tuple
    start:int|None
    end:int|None
    mutable:bool
    via:frozenset=frozenset()
    field:tuple=()

    def conflicts(self,other):
        if not (self.mutable or other.mutable) or not overlaps(self.origin,other.origin):
            return False
        if self.origin==other.origin:
            if self.end is not None and other.start is not None and self.end<=other.start:
                return False
            if other.end is not None and self.start is not None and other.end<=self.start:
                return False
        return True


def formals_borrowed(program,params,result,decl):
    explicit=decl.get("borrows")
    borrowed=[p[0] for p in params if program.layout(p[1]).get("borrowed") or len(p)==3]
    if not program.layout(result).get("borrowed"):
        demand(explicit is None,"UnexpectedLifetime",decl["id"])
        return None
    demand(borrowed,"LocalReferenceEscape",decl["id"])
    if explicit is None and len(borrowed)==1:
        return borrowed[0]
    demand(isinstance(explicit,str) and explicit in borrowed,"MissingLifetimeBasis",decl["id"])
    return explicit


class RegionBody(OwnedBody):
    def __init__(self,program,params,locals_,result,substitute,witnesses):
        super().__init__(program,params,locals_,result,substitute,witnesses)
        self.params=params
        self.bindings={}
        self.ended_aliases=set()
        self.raw_sources={}
        self.expired_raw=set()
        self.raw_bases={}
        self.local_names={ident for ident,_ in locals_}
        self.basis=None
        for ident,t,*_ in locals_:
            demand(not self.p.layout(t).get("borrowed"),"BorrowedLocalRequiresScope",ident)
        for ident,t,*mode in params:
            if self.p.layout(t).get("borrowed"):
                demand(not mode,"ReferenceRebinding",ident)
                self.bindings[ident]=self.parameter_loans(ident,t)

    def parameter_loans(self,ident,t,path=()):
        d=self.p.layout(t)
        if d["kind"]=="reference":
            return [Loan((ident,*path),0,None,d["mutable"],frozenset({ident}),path)]
        return [f for field,ft in d["fields"] if self.p.layout(ft).get("borrowed")
                for f in self.parameter_loans(ident,ft,(*path,field))]

    def bind_contract(self,decl):
        self.basis=formals_borrowed(self.p,self.params,self.result,decl)

    def available(self,path):
        if path[0] in self.ended_aliases and path[0] not in self.vars:
            demand(False,"ExpiredReference",path[0])
        super().available(path)
        if path[0] not in self.bindings:
            for loans in self.bindings.values():
                demand(not any(overlaps(path,f.origin) for f in loans),"ActiveRegionLoan",".".join(path))

    def verify_access(self,facts):
        for i,f in enumerate(facts):
            demand(not any(f.conflicts(g) for g in facts[:i]),"OverlappingLoans",f.origin)
            for alias,live in self.bindings.items():
                if alias not in f.via:
                    demand(not any(f.conflicts(g) for g in live),"OverlappingLoans",f.origin)

    def region_facts(self,place):
        demand(isinstance(place,str),"ReferencePlace",place)
        ident,*parts=place.split(".")
        path=tuple(parts)
        demand(ident in self.bindings,"ExpiredReference",ident)
        facts=[replace(f,field=f.field[len(path):]) for f in self.bindings[ident]
               if f.field[:len(path)]==path]
        demand(facts,"ReferencePlace",place)
        return facts

    def annotated(self,expr,typ):
        self.annotations[key(expr)]=typ
        return expr

    def loan(self,args,raw=False):
        require(len(args)==4,"loan requires type, source, offset and count")
        declared,place,offset,count=args
        typ=self.sub(declared)
        desc=self.p.layout(typ)
        demand(desc["kind"]=="reference","ExpectedReference",typ)
        parent=self.raw_type(place)
        pd=self.p.layout(parent)
        element=desc["element"]
        width=self.p.layout(element)["size"]
        # Loan formation never evaluates a side effect which could invalidate its basis.
        demand(not any(self.call_effects(v) for v in (offset,count)),"UnstableLoanRange",place)
        count=self.expr(count,"U64")
        if raw:
            from region_platform import checked_type_id
            checked_type_id(self.p,element)
            demand(pd["kind"]=="reference" and isinstance(offset,str) and self.place(offset)=="Raw<"+element+">",
                   "PointerType",offset)
            self.check_raw_input(offset)
        else:
            offset=self.expr(offset,"U64")
        mutable=desc["mutable"]
        if pd["kind"]=="reference":
            demand(pd["element"]==element and (not mutable or pd["mutable"]),"LoanPermission",place)
            bases=self.region_facts(place)
        else:
            super().available(place_path(place))
            # A borrowed record materializes several already checked descriptors. Only its leaves are loanable.
            demand(not pd.get("borrowed"),"ExpectedReference",parent)
            if parent=="Mapping":
                demand(bit_valid(self.p,element),"InvalidMappedType",element)
            else:
                source_element=pd.get("element",parent) if pd["kind"] in ("array","vec","slice") else parent
                demand(element==source_element or (pd["kind"]=="array" and element==parent),"InvalidReferent",element)
                demand(bit_valid(self.p,element) or element in ("Bool","Unit"),"InvalidReferent",element)
            end=None if pd["kind"] in ("vec","slice") or parent=="Mapping" else pd["size"]
            bases=[Loan(place_path(place),0,end,mutable)]
        demand(type(count)!=int or count<=PTRDIFF_MAX//width,"LoanOverflow",count)
        bounded=(not raw and type(offset)==int and type(count)==int)
        if bounded:
            length=count*width
            demand(offset<=PTRDIFF_MAX-length,"LoanOverflow",place)
            demand(offset%self.p.layout(element)["align"]==0,"LoanAlignment",offset)
        facts=[]
        for f in bases:
            first=f.start+offset if bounded and f.start is not None else None
            end=first+length if first is not None else None
            demand(end is None or f.end is None or end<=f.end,"LoanBounds",place)
            facts.append(replace(f,start=first,end=end,mutable=mutable,field=()))
        self.verify_access(facts)
        form=["loan.raw" if raw else "loan",typ,place,offset,count]
        return self.annotated(form,typ),typ,facts

    def view_expr(self,expr):
        if isinstance(expr,str):
            typ=self.place(expr)
            facts=self.region_facts(expr)
            self.verify_access(facts)
            return self.annotated(expr,typ),typ,facts
        require(isinstance(expr,list) and expr,"expected borrowed expression")
        op,*args=expr
        if op in ("loan","loan.raw"):
            return self.loan(args,op=="loan.raw")
        if op=="call":
            return self.checked_call(args)
        demand(op=="record" and bool(args),"BorrowedValueRequired",op)
        typ=self.sub(args[0])
        desc=self.p.layout(typ)
        demand(desc["kind"]=="record" and desc.get("borrowed"),"ExpectedBorrowedRecord",typ)
        require(len(args)-1==len(desc["fields"]),"record arity")
        facts=[]
        values=[]
        for (field,t),arg in zip(desc["fields"],args[1:]):
            if self.p.layout(t).get("borrowed"):
                val,vt,loans=self.view_expr(arg)
                demand(vt==t,"StructuredTypeMismatch",[vt,t])
                facts.extend(replace(f,field=(field,*f.field)) for f in loans)
            else:
                demand(not self.call_effects(arg),"UnstableLoanRange",field)
                val=self.expr(arg,t)
            values.append(val)
        self.verify_access(facts)
        return self.annotated([op,typ,*values],typ),typ,facts

    def checked_call(self,args):
        target=args[0]
        self.check_call_effect(target)
        target,params,result=self.p.instance(target,[],[])
        demand(len(params)==len(args)-1 and self.p.policy.edge(len(params),len(args)-1,True),"CallArity",target)
        expected=formals_borrowed(self.p,params,result,self.p.function(target))
        values=[]
        all_facts=[]
        returned=[]
        for p,arg in zip(params,args[1:]):
            t=p[1]
            facts=[]
            if self.p.layout(t).get("borrowed"):
                v,vt,facts=self.view_expr(arg)
                demand(vt==t,"StructuredTypeMismatch",[vt,t])
            elif len(p)==3:
                demand(self.place(arg)==t,"BorrowType",arg)
                facts=[Loan(place_path(arg),0,None,True)]
                v=arg
            else:
                demand(not self.call_effects(arg),"UnstableBorrowArgument",arg)
                v=self.expr(arg,t)
            values.append(v)
            all_facts.extend(facts)
            if p[0]==expected:
                returned=facts
        self.verify_access(all_facts)
        if expected:
            # A callee can narrow any input interval. Conservatively reserve each
            # complete contributing interval for the lifetime of the returned view.
            shape=self.parameter_loans("result",result)
            returned=[replace(f,field=part.field,mutable=part.mutable)
                      for part in shape for f in returned]
        return self.annotated(["call",target,*values],result),result,returned

    def check_raw_input(self,place):
        demand(isinstance(place,str),"RawPointerPlace",place)
        demand(place not in self.expired_raw,"ExpiredRawPointer",place)

    def pointer_state(self):
        return self.raw_sources.copy(),self.raw_bases.copy(),self.expired_raw.copy()

    def set_pointer_state(self,state):
        sources,bases,expired=state
        self.raw_sources,self.raw_bases,self.expired_raw=sources.copy(),bases.copy(),expired.copy()

    def join_pointers(self,states):
        if not states:
            return
        self.set_pointer_state(states[0])
        for sources,bases,expired in states[1:]:
            self.expired_raw.update(expired)
            for ptr in self.raw_sources.keys()|sources.keys():
                if self.raw_sources.get(ptr)!=sources.get(ptr) or self.raw_bases.get(ptr)!=bases.get(ptr):
                    self.expired_raw.add(ptr)
                    self.raw_sources.pop(ptr,None)
                    self.raw_bases.pop(ptr,None)

    def branch(self,rows,initial):
        if not hasattr(self,"pointer_branches"):
            return super().branch(rows,initial)
        context=self.pointer_branches
        if context["entry"] is None:
            # The selector has executed before any arm, including a loop's zero-iteration path.
            context["entry"]=self.pointer_state()
            if context["loop"]:
                context["exits"].append(context["entry"])
        incoming,exits=context["entry"],context["exits"]
        self.set_pointer_state(incoming)
        block=super().branch(rows,initial)
        if not block[1]:
            exits.append(self.pointer_state())
        return block

    def check_call_effect(self,target):
        if not self.bindings or not isinstance(target,str):
            return
        # A caller can hold a view that the callee cannot name. A free-standing
        # raw access in any transitive callee must not bypass that loan.
        seen=set()
        def reaches_raw(fn):
            if fn in seen:
                return False
            seen.add(fn)
            def walk(tree):
                if not isinstance(tree,list):
                    return False
                if tree and isinstance(tree[0],str):
                    if tree[0] in ("raw.read","raw.write","wcall"):
                        return True
                    if tree[0] in ("call","apply") and len(tree)>1 and isinstance(tree[1],str) and reaches_raw(tree[1]):
                        return True
                return any(walk(node) for node in tree)
            return walk(self.p.function(fn)["body"])
        demand(not reaches_raw(target),"RawEffectDuringLoan",target)

    def call_effects(self,expr):
        from region_platform import OPS
        changed=super().call_effects(expr)
        if isinstance(expr,list) and expr and isinstance(expr[0],str) and expr[0] in OPS:
            for kind,arg in zip(OPS[expr[0]][1].split(),expr[1:]):
                if kind.endswith("!") and is_place(arg):
                    changed.append(place_path(arg))
        return changed

    def expression(self,raw,expected=None):
        if isinstance(raw,str) and raw.split(".")[0] in self.bindings:
            demand(not self.p.layout(self.raw_type(raw)).get("borrowed"),"BorrowEscape",raw)
        if isinstance(raw,str):
            self.check_raw_input(raw)
            demand(raw not in self.raw_sources,"RawBorrowEscape",raw)
        value,t=super().expression(raw,expected)
        demand(not self.p.layout(t).get("borrowed"),"BorrowEscape",t)
        return value,t

    def operator(self,op,args):
        from region_platform import check
        if op=="load.ref":
            require(len(args)==2,"load.ref requires reference and index")
            typ=self.place(args[0])
            desc=self.p.layout(typ)
            demand(desc["kind"]=="reference","ExpectedReference",typ)
            self.verify_access([replace(f,mutable=False) for f in self.region_facts(args[0])])
            demand(not self.call_effects(args[1]),"UnstableLoanRange",args[0])
            return [op,args[0],self.expr(args[1],"U64")],desc["element"]
        if op in ("call","apply","wcall") and args and isinstance(args[0],str):
            self.check_call_effect(self.witnesses.get(args[0],args[0]) if op=="wcall" else args[0])
        if op=="call" and args and isinstance(args[0],str):
            sig=self.p.function(args[0])
            if not sig.get("typeParams") and any(self.p.layout(t).get("borrowed") for t in
                                                  [sig["result"],*(p[1] for p in sig["params"])]):
                v,t,_=self.checked_call(args)
                return v,t
        if op.startswith(("raw.","region.")):
            self.check_platform(op,args)
            accepted=check(self,op,args)
            if accepted is not None:
                if op in ("raw.read","raw.write") and self.bindings:
                    ptr=args[1] if op=="raw.read" else args[0]
                    return ["region.guarded",self.raw_bases[ptr],ptr,accepted[0]],accepted[1]
                return accepted
        if op in ("loan","loan.raw"):
            raise_lifetime="LocalReferenceEscape" if self.basis is None else "BorrowEscape"
            demand(False,raise_lifetime,op)
        return super().operator(op,args)

    def check_platform(self,op,args):
        if not args:
            return
        if op=="raw.of" and len(args)==2:
            demand(isinstance(args[0],str) and args[0] in self.local_names,"RawBorrowEscape",args[0])
            facts=self.region_facts(args[1])
            self.verify_access(facts)
            self.raw_sources[args[0]]=facts
            self.raw_bases[args[0]]=args[1]
            self.expired_raw.discard(args[0])
        elif op in ("raw.cast","raw.add","raw.token","raw.read") and len(args)>=2:
            demand(isinstance(args[1],str),"RawPointerPlace",args[1])
            self.check_raw_input(args[1])
            if op in ("raw.cast","raw.add"):
                demand(isinstance(args[0],str),"RawPointerPlace",args[0])
                src=self.raw_sources.get(args[1])
                if src:
                    demand(args[0] in self.local_names,"RawBorrowEscape",args[0])
                    self.raw_sources[args[0]]=src
                    self.raw_bases[args[0]]=self.raw_bases[args[1]]
                else:
                    self.raw_sources.pop(args[0],None)
                self.expired_raw.discard(args[0])
        elif op=="raw.from":
            demand(isinstance(args[0],str),"RawPointerPlace",args[0])
            if len(args)==5 and is_place(args[1]) and self.p.layout(self.raw_type(args[1]))["kind"]=="reference":
                demand(args[0] in self.local_names,"RawBorrowEscape",args[0])
                facts=self.region_facts(args[1])
                self.verify_access(facts)
                self.raw_sources[args[0]]=facts
                self.raw_bases[args[0]]=args[1]
            else:
                self.raw_sources.pop(args[0],None)
            self.expired_raw.discard(args[0])
        if op in ("raw.read","raw.write") and len(args)==2:
            ptr=args[1] if op=="raw.read" else args[0]
            demand(isinstance(ptr,str),"RawPointerPlace",ptr)
            self.check_raw_input(ptr)
            if self.bindings:
                facts=self.raw_sources.get(ptr,[])
                demand(facts,"RawAccessDuringLoan",ptr)
                if op=="raw.write":
                    demand(all(f.mutable for f in facts),"ReadOnlyLoan",ptr)
                self.verify_access([replace(f,mutable=op=="raw.write") for f in facts])

    def block(self,rows):
        result=[]
        terminated=False
        for row in array(rows):
            require(isinstance(row,list) and bool(row),"expected statement")
            op,*args=row
            returns=False
            if op=="with.loan":
                require(len(args)==3,"with.loan requires alias, value and body")
                ident=name(args[0])
                demand(ident not in self.vars,"DuplicateBinding",ident)
                value,t,facts=self.view_expr(args[1])
                demand(self.p.layout(t).get("borrowed"),"ExpectedReference",t)
                self.vars[ident]=t
                self.bindings[ident]=[replace(f,via=f.via|{ident}) for f in facts]
                try:
                    group,returns=self.block(args[2])
                finally:
                    del self.vars[ident],self.bindings[ident]
                    self.ended_aliases.add(ident)
                    for place,loans in list(self.raw_sources.items()):
                        if any(ident in f.via for f in loans):
                            self.expired_raw.add(place)
                            del self.raw_sources[place]
                item=[op,ident,value,group]
            elif op=="store.ref":
                require(len(args)==3,"store.ref requires reference, index and value")
                ref,index,val=args
                typ=self.place(ref)
                desc=self.p.layout(typ)
                demand(desc["kind"]=="reference" and desc["mutable"],"ReadOnlyLoan",ref)
                self.verify_access(self.region_facts(ref))
                demand(not any(self.call_effects(e) for e in (index,val)),"UnstableLoanRange",ref)
                item=[op,ref,self.expr(index,"U64"),self.expr(val,desc["element"])]
            elif op=="return" and self.p.layout(self.result).get("borrowed"):
                require(len(args)==1,"borrowed return requires value")
                value,t,facts=self.view_expr(args[0])
                demand(t==self.result,"StructuredTypeMismatch",[t,self.result])
                demand(facts and all(f.origin[0]==self.basis for f in facts),"LocalReferenceEscape",self.basis)
                if self.basis in self.bindings:
                    # A by-value borrowed record also contains ordinary copied fields.
                    # Only its reference leaves designate the caller's backing storage.
                    external={f.origin for f in self.bindings[self.basis]}
                    demand(all(f.origin in external for f in facts),"LocalReferenceEscape",self.basis)
                self.check_exit()
                item=[op,value]
                returns=True
            else:
                if op=="set" and args and is_place(args[0]):
                    lhs=args[0]
                    demand(not self.p.layout(self.raw_type(lhs)).get("borrowed"),"BorrowEscape",lhs)
                    for fs in self.bindings.values():
                        demand(not any(overlaps(place_path(lhs),f.origin) for f in fs),"ActiveRegionLoan",lhs)
                if op in ("drop","set","take") and args and isinstance(args[0],str):
                    self.check_raw_input(args[0])
                if op in ("if","while","match"):
                    outer=getattr(self,"pointer_branches",None)
                    exits=[]
                    self.pointer_branches={"entry":None,"exits":exits,"loop":op=="while"}
                    try:
                        checked,returns=super().block([row])
                    finally:
                        if outer is None:
                            del self.pointer_branches
                        else:
                            self.pointer_branches=outer
                    self.join_pointers(exits)
                else:
                    checked,returns=super().block([row])
                item=checked[0]
            result.append(item)
            terminated=terminated or returns
        return result,terminated
