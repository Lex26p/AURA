"""Typed integer, layout and indexed-place operations for data-model/1."""
import re

from data_layout import INTEGERS
from frontend import require
from structured_semantic import ARITHMETIC, COMPARISONS, Body, demand, key


class DataBody(Body):
    def __init__(self, *args, **kwargs):
        self.place_forms={}
        super().__init__(*args,**kwargs)

    def place(self,path):
        if isinstance(path,str):
            return super().place(path)
        require(isinstance(path,list) and len(path)==3 and path[0] in ("at","member"), "expected indexed/field place")
        op,parent,part=path
        t=self.place(parent)
        parent=self.place_forms.get(key(parent),parent)
        if op=="member":
            target=self.member(t,part,"fields")
        else:
            desc=self.p.layout(t)
            demand(desc["kind"] in ("array","vec","slice"),"ExpectedCollection",t)
            part=self.expr(part,"USize")
            target=desc["element"]
        self.place_forms[key(path)]=[op,parent,part]
        return target

    def borrow_path(self,place):
        if isinstance(place,str):
            return tuple(place.split("."))
        op,parent,part=place
        return (*self.borrow_path(parent),part if op=="member" else "*")

    def guaranteed_alignment(self,place):
        if isinstance(place,str) and "." in place:
            root,*fields=place.split(".")
            place=root
            for field in fields:
                place=["member",place,field]
        if isinstance(place,str):
            return self.p.layout(self.place(place))["align"]
        op,parent,part=place
        alignment=self.guaranteed_alignment(parent)
        container=self.p.layout(self.place(parent))
        if op=="at":
            child=self.p.layout(container["element"])["align"]
            return child if container["kind"] in ("vec","slice") else min(alignment,child)
        idx=next(i for i,(field,_) in enumerate(container["fields"]) if field==part)
        offset=container["offsets"][idx]
        return min(alignment,offset & -offset) if offset else alignment

    def check_borrow(self,arg,borrowed):
        demand(self.guaranteed_alignment(arg)>=self.p.layout(self.place(arg))["align"],"UnalignedBorrow",arg)
        path=self.borrow_path(arg)
        for other in borrowed:
            common=min(len(path),len(other))
            demand(path[:common]!=other[:common],"BorrowConflict",arg)
        borrowed.add(path)

    def vector(self,path):
        desc=self.p.layout(self.place(path))
        demand(desc["kind"] in ("array","vec","slice"), "ExpectedCollection",path)
        return desc["element"]

    def operator(self,op,args):
        if op.startswith("fp."):
            from scalar_fp import operator
            return operator(self,op,args)
        if op in ("at","member"):
            target=self.place([op,*args])
            demand(self.p.layout(target)["copy"],"OwnerCopy",target)
            return self.place_forms[key([op,*args])],target
        if op in ("sizeof","alignof","offsetof"):
            require(len(args)==(2 if op=="offsetof" else 1), "layout query arity")
            t=self.sub(args[0])
            desc=self.p.layout(t)
            if op=="offsetof":
                self.member(t,args[1],"fields")
            return [op,t,*args[1:]],"USize"
        if op=="int" and len(args)==2:
            t=self.sub(args[0])
            demand(t in INTEGERS,"ExpectedInteger",t)
            text=args[1]
            require(isinstance(text,str) and re.fullmatch(r"-?(0|[1-9][0-9]{0,19})",text), "expected integer string")
            bits,signed=INTEGERS[t]
            demand(-(1<<(bits-1))*signed <= int(text) < 1<<(bits-int(signed)), "IntegerRange",[t,text])
            return [op,t,text],t
        if op in ("as","as.ok") and len(args)==2:
            t=self.sub(args[0])
            value,actual=self.expression(args[1])
            demand(t in INTEGERS and actual in INTEGERS, "InvalidConversion",[actual,t])
            return [op,t,value],t if op=="as" else "Bool"
        if op in ARITHMETIC|COMPARISONS|{"bit.and","bit.or","sub.ok"}:
            require(len(args)==2,"binary operation arity")
            a,t=self.expression(args[0])
            b=self.expr(args[1],t)
            demand(t in INTEGERS or t=="Bool" and op in ("==","!="),"InvalidOperand",[op,t])
            return [op,a,b],"Bool" if op in COMPARISONS or op.endswith(".ok") else t
        if op=="bit.not" and len(args)==1:
            v,t=self.expression(args[0])
            demand(t in INTEGERS,"InvalidOperand",[op,t])
            return [op,v],t
        if op in ("get","len","reserve") and len(args)==(1 if op=="len" else 2):
            element=self.vector(args[0])
            if op=="get":
                demand(self.p.layout(element)["copy"],"OwnerCopy",element)
            if op=="reserve":
                demand(self.p.layout(self.place(args[0]))["kind"]=="vec","ExpectedVector",args[0])
        return super().operator(op,args)
