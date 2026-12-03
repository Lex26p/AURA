"""Affine places, exclusive lexical views and path-sensitive ownership for data-model/1."""
from data_semantic import DataBody
from frontend import array, name, require
from structured_semantic import demand, key


def place_path(place):
    """Ignore dynamic index values when testing whether two places might overlap."""
    if isinstance(place,str):
        return tuple(place.split("."))
    require(isinstance(place,list) and len(place)==3 and place[0] in ("at","member"),"expected a place")
    return (*place_path(place[1]), "*" if place[0]=="at" else name(place[2]))


def overlaps(a,b):
    n=min(len(a),len(b))
    return a[:n]==b[:n]


def is_place(value):
    return isinstance(value,str) or isinstance(value,list) and value and value[0] in ("at","member")


class OwnedBody(DataBody):
    def __init__(self, program, params, locals_, result, substitute, witnesses):
        self.dead=set()
        self.borrowed=set()
        self.mutables={p[0] for p in params if len(p)==3}
        self.aliases=set()
        super().__init__(program,params,locals_,result,substitute,witnesses)
        for t in [result,*(p[1] for p in params),*(p[1] for p in locals_)]:
            demand(self.p.layout(t)["kind"]!="slice","BorrowEscape",t)

    def available(self,path):
        demand(not any(overlaps(path,other) for other in self.borrowed),"BorrowConflict",".".join(path))
        demand(not any(overlaps(path,other) for other in self.dead),"UseAfterMove",".".join(path))

    def place(self,value):
        self.available(place_path(value))
        return self.raw_type(value)

    def raw_type(self,value):
        if isinstance(value,str):
            return super().place(value)
        require(isinstance(value,list) and len(value)==3 and value[0] in ("at","member"),"expected a place")
        op,parent,part=value
        t=self.raw_type(parent)
        if op=="member":
            child=self.member(t,part,"fields")
        else:
            desc=self.p.layout(t)
            demand(desc["kind"] in ("vec","array","slice"),"ExpectedCollection",t)
            # Address computations must not invalidate the collection whose address is being formed.
            demand(not self.call_effects(part),"UnstablePlaceIndex",value)
            part=self.expr(part,"USize")
            child=desc["element"]
        self.place_forms[key(value)]=[op,self.place_forms.get(key(parent),parent),part]
        return child

    def consume(self,place):
        path=place_path(place)
        demand("*" not in path,"IndexedMoveRequiresReplacement",place)
        self.available(path)
        t=self.raw_type(place)
        demand(not self.p.layout(t)["copy"] and self.p.layout(t)["kind"]!="slice","ExpectedOwner",t)
        self.dead.add(path)
        return t

    def guaranteed_alignment(self,place):
        if isinstance(place,str):
            root,*fields=place.split(".")
            path=root
            for field in fields:
                path=["member",path,field]
            if not fields:
                return self.p.layout(self.raw_type(root))["align"]
            return self.guaranteed_alignment(path)
        op,parent,part=place
        desc=self.p.layout(self.raw_type(parent))
        align=self.guaranteed_alignment(parent)
        if op=="at":
            child=self.p.layout(desc["element"])["align"]
            return child if desc["kind"] in ("slice","vec") else min(align,child)
        idx=next(i for i,(field,_) in enumerate(desc["fields"]) if field==part)
        offset=desc["offsets"][idx]
        return min(align,offset & -offset) if offset else align

    def initialize(self,place):
        path=place_path(place)
        # A field can be initialized after the enclosing record has been moved.
        # Retain the absence of all its untouched siblings.
        remaining=set()
        for prior in self.dead:
            if not overlaps(path,prior):
                remaining.add(prior)
            elif len(prior)<len(path):
                prefix=prior
                for part in path[len(prior):]:
                    layout=self.p.layout(self.raw_type(".".join(prefix)))
                    demand(layout["kind"]=="record","UseAfterMove",place)
                    remaining.update((*prefix,field) for field,_ in layout["fields"] if field!=part)
                    prefix=(*prefix,part)
        self.dead=remaining

    def sequence(self,place):
        layout=self.p.layout(self.place(place))
        demand(layout["kind"] in ("vec","array","slice"),"ExpectedSequence",place)
        return layout

    def check_exit(self):
        for path in self.dead:
            demand(path[0] not in self.mutables|self.aliases,"IncompleteBorrow",path)

    def branch(self,rows,initial):
        self.dead=set(initial)
        block,returns=self.block(rows)
        return block,returns,set(self.dead)

    def join(self,branches):
        self.dead=set().union(*(dead for _,returns,dead in branches if not returns))

    def call_effects(self,expr):
        """Writes evaluated by argument expressions can invalidate an earlier indexed borrow."""
        if not isinstance(expr,list) or not expr or not isinstance(expr[0],str):
            return []
        op,*args=expr
        changed=[]
        if op in ("move","take","take.variant","replace","reserve","reserve.result","bank.swap") and args and is_place(args[0]):
            changed.append(place_path(args[0]))
        if op in ("call","apply") and args and isinstance(args[0],str) and args[0] in self.p.funcs:
            actual=args[3:] if op=="apply" else args[1:]
            for p,a in zip(self.p.function(args[0])["params"],actual):
                if len(p)==3 and is_place(a):
                    changed.append(place_path(a))
        for a in args:
            changed.extend(self.call_effects(a))
        return changed

    def operator(self,op,args):
        if op in ("bank.new","bank.link","bank.get","bank.swap","link.status"):
            from nominal_generics import operation
            return operation(self,op,args)
        if op in ("get","reserve","reserve.result","take","replace") and args and is_place(args[0]):
            self.stable_during(args[0],args[1:])
        if op in ("call","apply") and args and isinstance(args[0],str) and args[0] in self.p.funcs:
            actual=args[3:] if op=="apply" else args[1:]
            loans=[]
            for p,arg in zip(self.p.function(args[0])["params"],actual):
                for changed in self.call_effects(arg):
                    demand(not any(overlaps(changed,loan) for loan in loans),"BorrowConflict",arg)
                if len(p)==3 and is_place(arg):
                    loans.append(place_path(arg))
        if op in ("and","or") and len(args)==2:
            a=self.expr(args[0],"Bool")
            before=set(self.dead)
            b=self.expr(args[1],"Bool")
            self.dead.update(before)
            return [op,a,b],"Bool"
        if op=="empty" and len(args)==1:
            t=self.sub(args[0])
            demand(self.p.layout(t)["kind"]!="slice","BorrowEscape",t)
            return [op,t],t
        if op=="move" and len(args)==1:
            return [op,args[0]],self.consume(args[0])
        if op=="reserve.result" and len(args)==2:
            demand(self.sequence(args[0])["kind"]=="vec","ExpectedVector",args[0])
            return [op,args[0],self.expr(args[1],"USize")],"StorageStatus"
        if op in ("take","replace") and len(args)==(2 if op=="take" else 3):
            layout=self.sequence(args[0])
            demand(op!="take" or layout["kind"]=="vec","ExpectedVector",args[0])
            idx=self.expr(args[1],"USize")
            t=layout["element"]
            val=[self.expr(args[2],t)] if op=="replace" else []
            self.available(place_path(args[0]))
            return [op,args[0],idx,*val],t
        if op=="field" and len(args)==2 and is_place(args[0]):
            return self.operator("member",args)
        if op in ("is","payload","take.variant") and len(args)==2 and is_place(args[0]):
            t=self.place(args[0])
            ft=self.member(t,args[1],"variants")
            if op=="take.variant":
                self.consume(args[0])
            else:
                demand(op=="is" or self.p.layout(ft)["copy"],"OwnerCopy",ft)
            # Direct access avoids forming a second owner to inspect a discriminant.
            return [{"is":"is.place","payload":"payload.place"}.get(op,op),*args],"Bool" if op=="is" else ft
        if op in ("is","payload","field") and args and not is_place(args[0]):
            value,t=self.expression(args[0])
            demand(self.p.layout(t)["copy"],"FreshOwnerRequiresPlace",t)
            if op=="field" and len(args)==2:
                return [op,value,args[1]],self.member(t,args[1],"fields")
            if op in ("is","payload") and len(args)==2:
                ft=self.member(t,args[1],"variants")
                return [op,value,args[1]],"Bool" if op=="is" else ft
        if op=="get" and len(args)==2:
            layout=self.sequence(args[0])
            demand(self.p.layout(layout["element"])["copy"],"OwnerCopy",layout["element"])
        if op in ("at","member") and len(args)==2:
            t=self.place([op,*args])
            demand(self.p.layout(t)["copy"],"OwnerCopy",t)
        return super().operator(op,args)

    def stable_during(self,place,expressions):
        path=place_path(place)
        demand(not any(overlaps(path,changed) for expr in expressions for changed in self.call_effects(expr)),
               "BorrowConflict",place)

    def scope(self,op,args):
        offset=1 if op=="with.elem" else 2
        require(len(args)==3+offset,"invalid lexical view")
        base=args[0]
        element=self.sequence(base)["element"]
        self.stable_during(base,args[1:1+offset])
        demand(self.guaranteed_alignment(["at",base,["as","USize",0]])>=self.p.layout(element)["align"],
               "UnalignedBorrow",base)
        indices=[self.expr(v,"USize") for v in args[1:1+offset]]
        ident=name(args[-2])
        demand(ident not in self.vars,"DuplicateBinding",ident)
        t=element if op=="with.elem" else "Slice<"+element+">"
        self.p.layout(t)
        self.vars[ident]=t
        path=place_path(base)
        self.borrowed.add(path)
        self.aliases.add(ident)
        try:
            body,returns=self.block(args[-1])
            demand(not any(p[0]==ident for p in self.dead),"IncompleteBorrow",ident)
        finally:
            self.vars.pop(ident)
            self.aliases.remove(ident)
            self.borrowed.remove(path)
        return [op,base,*indices,ident,body],returns

    def block(self,rows):
        checked=[]
        terminated=False
        for row in array(rows):
            require(isinstance(row,list) and row and isinstance(row[0],str),"expected statement")
            op,*args=row
            returns=False
            if op=="if" and len(args)==3:
                cond=self.expr(args[0],"Bool")
                demand(self.p.policy.edge(1,1,True),"RejectedCondition",op)
                before=set(self.dead)
                yes=self.branch(args[1],before)
                no=self.branch(args[2],before)
                self.join([yes,no])
                item=[op,cond,yes[0],no[0]]
                returns=yes[1] and no[1]
            elif op=="while" and len(args)==2:
                before=set(self.dead)
                cond=self.expr(args[0],"Bool")
                demand(self.dead==before and self.p.policy.edge(1,1,True),"LoopOwnership",op)
                body=self.branch(args[1],before)
                demand(body[1] or body[2]<=before,"LoopOwnership",op)
                self.dead=before
                item=[op,cond,body[0]]
            elif op=="match" and len(args)==2:
                t=self.place(args[0])
                layout=self.p.layout(t)
                demand(layout["kind"]=="sum","ExpectedSum",t)
                expected={k for k,_ in layout["variants"]}
                cases=array(args[1])
                require(all(isinstance(c,list) and len(c)==2 and isinstance(c[0],str) for c in cases),"match arm")
                demand({c[0] for c in cases}==expected and len(cases)==len(expected),"NonExhaustiveMatch",t)
                before=set(self.dead)
                branches=[self.branch(body,before) for _,body in cases]
                self.join(branches)
                item=[op,args[0],[[case[0],branch[0]] for case,branch in zip(cases,branches)]]
                returns=all(b[1] for b in branches)
            elif op in ("with.elem","with.slice"):
                item,returns=self.scope(op,args)
            elif op=="try.push" and len(args)==5:
                seq,owner,status,yes,no=args
                layout=self.sequence(seq)
                demand(layout["kind"]=="vec" and self.place(owner)==layout["element"] and
                       self.place(status)=="StorageStatus","InvalidInsert",seq)
                demand(not overlaps(place_path(seq),place_path(owner)),"BorrowConflict",owner)
                before=set(self.dead)
                self.consume(owner)
                accepted=self.branch(yes,self.dead)
                refused=self.branch(no,before)
                self.join([accepted,refused])
                item=[op,seq,owner,status,accepted[0],refused[0]]
                returns=accepted[1] and refused[1]
            elif op=="set" and len(args)==2:
                path=place_path(args[0])
                demand(not any(overlaps(path,b) for b in self.borrowed),"BorrowConflict",args[0])
                if "*" in path:
                    self.available(path)
                    self.stable_during(args[0],[args[1]])
                t=self.raw_type(args[0])
                demand(self.p.layout(t)["kind"]!="slice","BorrowEscape",t)
                value=self.expr(args[1],t)
                self.initialize(args[0])
                item=[op,args[0],value]
            elif op=="drop" and len(args)==1:
                self.consume(args[0])
                item=row
            elif op=="remove" and len(args)==2:
                demand(self.sequence(args[0])["kind"]=="vec","ExpectedVector",args[0])
                self.stable_during(args[0],[args[1]])
                item=[op,args[0],self.expr(args[1],"USize")]
            else:
                if op in ("push","pop") and args:
                    demand(self.sequence(args[0])["kind"]=="vec","ExpectedVector",args[0])
                if op in ("push","put") and len(args)>=2:
                    self.stable_during(args[0],args[1:])
                values,returns=super().block([row])
                item=values[0]
                if op in ("push","put"):
                    self.available(place_path(args[0]))
                if op=="return":
                    self.check_exit()
            checked.append(item)
            terminated=terminated or returns
        return checked,terminated
