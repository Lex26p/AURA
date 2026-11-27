"""Typed Linux ABI transport for immutable W1 inputs and native SIR output."""
import ctypes
from hashlib import sha256
from w1.wire import Failure, Where, cj1
from . import abi as a


class WireArena:
    hash_domains=("memory-state","sir")
    def __init__(self,literals,budget):
        self.mem=(ctypes.c_uint32*a.WORDS)()
        self.mem[a.NEXT],self.mem[a.POOL],self.mem[a.BUDGET]=1,a.PBASE,budget
        self.mem[20:30]=[10**i for i in reversed(range(10))]
        self.strings={}
        self.locations={}
        self.node(a.NIL)
        for expected,s in enumerate(literals,2):
            if self.string(s)!=expected:
                raise ValueError("semantic image contains duplicate string")

    def node(self,kind,first=0,last=0,length=0):
        mem=self.mem
        h=mem[a.NEXT]
        if h>=a.MAX_HANDLE:
            raise Failure("ResourceLimit","semantic",Where(),"semantic DOM handles")
        mem[a.NEXT]=h+1
        p=a.HBASE+4*h
        mem[p:p+4]=(kind,first,last,length)
        return h

    def alloc(self,n):
        p=self.mem[a.POOL]
        if p+n>a.PLIMIT:
            raise Failure("ResourceLimit","semantic",Where(),"semantic DOM word storage")
        self.mem[a.POOL]=p+n
        return p

    def string(self,s):
        if s in self.strings:
            return self.strings[s]
        b=s.encode("utf8"); p=self.alloc(len(b)); self.mem[p:p+len(b)]=b
        h=self.node(a.STRING,p,0,len(b))
        self.strings[s]=h
        return h

    def append(self,h,k,v):
        p=a.HBASE+4*h; item=self.alloc(3); prev=self.mem[p+2]
        self.mem[item:item+3]=(k,v,0)
        if prev: self.mem[prev+2]=item
        else: self.mem[p+1]=item
        self.mem[p+2]=item
        self.mem[p+3]+=1

    def store(self,value,ctx=None):
        if value is None: return 1
        if type(value) is str: return self.string(value)
        if type(value) is bool: return self.node(a.BOOLEAN,int(value))
        if type(value) is int and 0<=value<=0xffffffff: return self.node(a.UINT,value)
        if type(value) not in (list,dict):
            raise Failure("InvalidSIR","validation",ctx or Where(),"invalid typed interchange value")
        obj=isinstance(value,dict)
        h=self.node(a.OBJECT if obj else a.ARRAY)
        if ctx is not None:
            self.locations[h]=ctx
        for key,v in (value.items() if obj else enumerate(value)):
            child=ctx
            if ctx is not None:
                child=ctx.at(key)
                if isinstance(v,dict) and "revisionID" in v and "snapshot" in v:
                    child=Where(v["revisionID"])
                if isinstance(v,dict) and isinstance(v.get("id"),str):
                    if "definitions" in v: child=child.at(module=v["id"])
                    elif "kind" in v and "visibility" in v: child=child.at(definition=v["id"])
                    elif "op" in v: child=child.at(node=v["id"])
            k=self.string(key) if obj else 0
            self.append(h,k,self.store(v,child))
        return h

    def capture(self,model):
        self.identity=(model["revision"],model["root"],model["project"])
        self.mem[a.ROOT]=self.store(model,Where(model["revision"]))
        if self.mem[a.NEXT]>a.INPUT_LIMIT:
            raise Failure("ResourceLimit","type",Where(model["revision"]),"source handle planes",a.INPUT_LIMIT,self.mem[a.NEXT])

    def edges(self,h):
        p=a.HBASE+4*h
        cur=self.mem[p+1]
        for _ in range(self.mem[p+3]):
            if not a.PBASE<=cur<=a.PLIMIT-3:
                raise ValueError("invalid native member")
            yield self.mem[cur],self.mem[cur+1]
            cur=self.mem[cur+2]
        if cur: raise ValueError("invalid native collection tail")

    def read(self,h,cache=None,depth=0):
        if not 0<h<self.mem[a.NEXT] or depth>128:
            raise Failure("InvalidSIR","validation",Where(),"native typed value or nesting")
        cache={} if cache is None else cache
        if h in cache: return cache[h]
        p=a.HBASE+4*h
        kind,x,_,n=self.mem[p:p+4]
        visit=lambda v:self.read(v,cache,depth+1)
        if kind==a.STRING: value=bytes(self.mem[x:x+n]).decode("utf8")
        elif kind==a.UINT: value=x
        elif kind==a.BOOLEAN: value=bool(x)
        elif kind==a.NIL: value=None
        elif kind==a.OBJECT:
            value={}
            for k,v in self.edges(h):
                name=visit(k)
                if not isinstance(name,str) or name in value:
                    raise Failure("InvalidSIR","validation",Where(),"nonunique native object key")
                value[name]=visit(v)
        elif kind==a.ARRAY: value=[visit(v) for _,v in self.edges(h)]
        elif kind==a.DIGEST:
            domain=visit(x)
            if domain not in self.hash_domains:
                raise ValueError(("unknown semantic hash domain",domain))
            value="sha256:"+sha256(("aura:"+domain+":1\0").encode()+cj1.wire(visit(n))).hexdigest()
        elif kind==a.SORTED:
            value=sorted(visit(x),key=lambda e:self.sort_key(e,n))
        else: raise ValueError(("unknown native DOM kind",kind))
        cache[h]=value
        return value

    @staticmethod
    def sort_key(v,order):
        if order==1: return (v["target"],v["state"])
        if isinstance(v,dict): return cj1.wire(v)
        return v

    def materialize(self):
        """Execute only requested wire sorts and domain hashes; preserve all other handles."""
        memo={}
        for h in range(2,self.mem[a.NEXT]):
            p=a.HBASE+4*h
            kind,x,_,n=self.mem[p:p+4]
            if kind==a.DIGEST:
                concrete=self.string(self.read(h,memo))
            elif kind==a.SORTED:
                order=sorted((v for _,v in self.edges(x)),key=lambda v:self.sort_key(self.read(v,memo),n))
                concrete=self.node(a.ARRAY)
                for v in order:
                    self.append(concrete,0,v)
            else: continue
            q=a.HBASE+4*concrete
            self.mem[p:p+4]=self.mem[q:q+4]
