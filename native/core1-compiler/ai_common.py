"""Wire errors shared by the AURA structural interface."""
from publication import canonical, digest


class Fault(Exception):
    def __init__(self,code,detail=None,**context):
        super().__init__(str(detail) if detail is not None else code)
        self.code=code
        self.detail=detail
        self.context=context


def reject(code,detail=None,**context):
    raise Fault(code,detail,**context)


def require(condition,code,detail=None,**context):
    if not condition:
        reject(code,detail,**context)


def identity(domain,value):
    return digest(("aura:ai:"+domain+":1\0").encode()+canonical(value))


def page(items,req,token):
    limit=req.get("limit",50)
    offset=req.get("cursor")
    require(type(limit) is int and 1<=limit<=1000,"InvalidRequest","page limit must be 1..1000")
    key=identity("page",token)
    if offset is None:
        start=0
    else:
        require(isinstance(offset,dict) and offset.get("key")==key and type(offset.get("offset")) is int
                and 0<=offset["offset"]<=len(items),"StaleID","cursor for different result")
        start=offset["offset"]
    end=min(start+limit,len(items))
    return {"items":items[start:end],"total":len(items),"nextCursor":{"key":key,"offset":end} if end<len(items) else None}
