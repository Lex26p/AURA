"""Concrete nominal records and sums, plus a finite non-owning descriptor."""
import re

from data_layout import PTRDIFF_MAX, aligned, check, describe, layout
from frontend import name
from publication import canonical, digest


IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
BUILTINS = {"Array":2,"Bank":2,"Descriptor":1,"Vec":1,"Slice":1,"Ref":1,"Mut":1,"Raw":1,"Fn":1}


def split(t):
    stem,sep,rest=t.partition("<")
    check(IDENT.fullmatch(stem),"UnknownType",t)
    if not sep:
        return stem,[]
    check(rest.endswith(">"),"InvalidTypeApplication",t)
    args=[]
    level=start=0
    for pos,c in enumerate(rest[:-1]):
        if c=="<":
            level+=1
        elif c==">":
            level-=1
            check(level>=0,"InvalidTypeApplication",t)
        elif c=="," and level==0:
            args.append(rest[start:pos])
            start=pos+1
    args.append(rest[start:-1])
    check(level==0 and all(args),"InvalidTypeApplication",t)
    return stem,args


def validate(program,t,formal=()):
    stem,args=split(t)
    if stem in formal or stem in program.scalar_names:
        check(not args,"TypeArity",t)
        return
    if stem in program.decls:
        arity=len(program.decls[stem].get("typeParams",[]))
    else:
        check(stem in BUILTINS,"UnknownType",stem)
        arity=BUILTINS[stem]
    check(len(args)==arity,"TypeArity",t)
    for i,a in enumerate(args):
        if i==1 and stem in ("Bank","Array"):
            check(re.fullmatch("[1-9][0-9]{0,18}",a) and int(a)<=PTRDIFF_MAX,"InvalidArrayLength",t)
        elif stem=="Fn":
            check(program.machine_model and a in program.foreign["signatures"],"FunctionSignature",a)
        else:
            validate(program,a,formal)


def substitute(t,env):
    return IDENT.sub(lambda m:env.get(m[0],m[0]),t)


def check_templates(program):
    for stem,decl in program.decls.items():
        params=decl.get("typeParams",[])
        check(isinstance(params,list) and all(name(p)==p for p in params)
              and len(params)==len(set(params)),"InvalidTypeParameters",stem)
        check(not set(params).intersection(program.scalar_names),"ShadowedType",stem)
        check(not set(params).intersection(program.decls.keys()|BUILTINS.keys()),"ShadowedType",stem)
        check(stem not in BUILTINS,"DuplicateDefinition",stem)
        for _,child in decl.get("fields",decl.get("variants",[])):
            validate(program,child,params)
    # Reject a declaration cycle even if no client requests an instance yet.
    # Following the nominal head avoids inventing an edge through a type
    # argument that its declaration may never store.
    done=set()
    def inspect(stem,stack):
        if stem in done:
            return
        check(stem not in stack,"RecursiveValueLayout",[*stack,stem])
        decl=program.decls[stem]
        for _,child in decl.get("fields",decl.get("variants",[])):
            head,args=split(child)
            while head=="Array":
                head,args=split(args[0])
            if head in program.decls:
                inspect(head,(*stack,stem))
        done.add(stem)
    for stem in program.decls:
        inspect(stem,())


def identity(program,t):
    stem,args=split(t)
    owner=program.type_origins.get(stem,"core."+stem)
    return [owner,[a if a.isdecimal() else identity(program,a) for a in args]]


def concrete_layout(program,t,active):
    stem,args=split(t)
    if stem=="Raw" and args and args[0] in active:
        validate(program,t)
        from region_platform import layout as pointer_layout
        return pointer_layout(t)
    if stem not in ("Descriptor","Bank") and not (stem in program.decls and program.decls[stem].get("typeParams")):
        return None
    validate(program,t)
    if stem=="Descriptor":
        # A target is a nominal type application, not a recursively embedded value.
        target=args[0]
        check(split(target)[0] in program.decls,"DescriptorTarget",target)
        return describe("descriptor",24,8,True,element=target,rights="read",
                        typeID=digest(canonical(identity(program,t))))
    if stem=="Bank":
        element,length=args
        check(split(element)[0] in program.decls,"DescriptorTarget",element)
        array_type="Array<"+element+","+length+">"
        items=program.layout(array_type,active)
        check(not items.get("borrowed"),"BorrowedStorage",element)
        align=max(8,items["align"])
        offset=aligned(8,items["align"])
        return describe("record",aligned(offset+items["size"],align),align,False,
                        intrinsic="bank",element=element,capacity=int(length),
                        fields=[["authority","Mapping"],["cells",array_type]],offsets=[0,offset],
                        representation="native")
    decl=program.decls[stem]
    for enclosing in active[:-1]:
        enclosing_stem,enclosing_args=split(enclosing)
        if enclosing_stem==stem:
            check(any(t==a or t in nested_terms(a) for a in enclosing_args),
                  "RecursiveValueLayout",t)
    formals=decl["typeParams"]
    env=dict(zip(formals,args,strict=True))
    for a in args:
        program.layout(a,active)
    group="fields" if "fields" in decl else "variants"
    body={**decl,group:[[k,substitute(v,env)] for k,v in decl[group]]}
    program.type_origins[t]=program.type_origins[stem]+"<"+",".join(args)+">"
    result=layout(program,t,active,declaration=body)
    result.update(origin=program.type_origins[stem],arguments=args,typeID=digest(canonical(identity(program,t))))
    check(not any(program.types[v].get("borrowed") for _,v in body[group]),"BorrowedStorage",t)
    return result


def nested_terms(t):
    if t.isdecimal():
        return set()
    _,args=split(t)
    return {a for a in args}|{item for a in args for item in nested_terms(a)}


def operation(body,op,args):
    from structured_semantic import demand
    if op not in ("bank.new","bank.link","bank.get","bank.swap","link.status"):
        return None
    demand(body.p.nominal_generics,"MissingCapability","nominal-generics/1")
    count=3 if op=="bank.swap" else 2
    demand(len(args)==count,"OperationArity",op)
    if op=="bank.new":
        t=body.sub(args[0])
        layout=body.p.layout(t)
        demand(layout.get("intrinsic")=="bank","ExpectedBank",t)
        return [op,t,body.expr(args[1],"Mapping")],t
    place=args[0]
    bank=body.p.layout(body.place(place))
    demand(bank.get("intrinsic")=="bank","ExpectedBank",place)
    body.stable_during(place,args[1:])
    target=bank["element"]
    descriptor="Descriptor<"+target+">"
    body.p.layout(descriptor)
    if op=="bank.link":
        return [op,place,body.expr(args[1],"USize")],descriptor
    if op=="bank.swap":
        return [op,place,body.expr(args[1],"USize"),body.expr(args[2],target)],target
    value=body.expr(args[1],descriptor)
    if op=="link.status":
        return [op,place,value],"RegionStatus"
    demand(body.p.layout(target)["copy"],"OwnerCopy",target)
    return [op,place,value],target
