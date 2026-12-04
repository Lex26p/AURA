"""Attribute emitted assembly to the exact checked occurrence and lexical scope."""
from contextlib import contextmanager
from itertools import groupby

from frontend import Diagnostic


def at(root,path):
    for i in path:
        root=root[i]
    return root


class TracedEmitter:
    def __init__(self,plan,fn,functions=None):
        super().__init__(plan,fn,functions)
        self.rows={}
        for row in fn["operations"]:
            value=at(fn["body"],row["path"])
            if isinstance(value,list):
                self.rows[id(value)]=row
        self.owner=None
        self.owners=[]
        self.slots={}
        self.call_frames={}
        self.visited=set()

    @contextmanager
    def scope(self,node):
        previous=self.owner
        if isinstance(node,list):
            self.owner=self.rows.get(id(node),previous)
            if self.owner:
                self.visited.add(self.owner["id"])
        try:
            yield
        finally:
            self.owner=previous

    def type_of(self,expr):
        if isinstance(expr,list) and id(expr) in self.rows:
            typ=self.rows[id(expr)]["result"]
            if typ in self.types:
                return typ
        if isinstance(expr,str):
            root,*fields=expr.split(".")
            if root in self.places:
                typ=self.places[root][0]
                for member in fields:
                    typ,_=self.field(typ,member)
                return typ
        return super().type_of(expr)

    def emit(self,*lines):
        self.owners.extend([self.owner["id"] if self.owner else None]*len(lines))
        super().emit(*lines)

    def statement(self,stmt):
        with self.scope(stmt):
            return super().statement(stmt)

    def address(self,place,reg):
        with self.scope(place):
            return super().address(place,reg)

    def value(self,expr):
        with self.scope(expr):
            return super().value(expr)

    def expression(self,expr,dest):
        with self.scope(expr):
            if isinstance(expr,list) and id(expr) in self.rows:
                self.slots[self.owner["id"]]=dest
            return super().expression(expr,dest)

    def trace(self,first,machine):
        offset=len(machine)-len(self.lines)-1  # leading symbol/directives and frame setup
        if machine[offset:offset+len(self.lines)]!=self.lines or len(self.lines)!=len(self.owners):
            raise Diagnostic("LoweringOrigin","assembly lines lost their occurrence","backend","semantic")
        owners=[None]*offset+ self.owners +[None]
        runs=[]
        line=first+1  # GNU as listing uses one-based source positions
        for owner,items in groupby(owners):
            end=line+sum(1 for _ in items)
            runs.append([line,end,owner])
            line=end
        trace = {"lines":runs,"results":self.slots,"visited":sorted(self.visited),
                "calls":self.call_frames,"end":self.end,"trap":self.trap,"frameBytes":(self.high+15)//16*16,
                "params":[[p[0],p[1],self.places[p[0]][1]] for p in self.fn["params"]]}
        direct = getattr(self, "direct_destination", None)
        if direct is not None:
            trace["directDestination"] = direct
        return trace
