"""Byte layouts for data-model/1 on the Linux LP64 target."""
import re

from frontend import Diagnostic

INTEGERS = {"U8":(8,False), "U16":(16,False), "U32":(32,False), "U64":(64,False),
            "USize":(64,False), "I8":(8,True), "I16":(16,True), "I32":(32,True),
            "I64":(64,True), "ISize":(64,True)}
PTRDIFF_MAX = (1 << 63) - 1


def check(ok, code, detail):
    if not ok:
        raise Diagnostic(code,detail,"layout","frontend")


def aligned(value, alignment):
    return (value + alignment - 1) // alignment * alignment


def describe(kind, size, align, copy, **members):
    check(0 < size <= PTRDIFF_MAX, "LayoutOverflow",size)
    return {"kind":kind,"size":size,"align":align,"copy":copy,"words":(size+7)//8,**members}


def scalars():
    result={t:describe("scalar",n//8,n//8,True,bits=n,signed=s) for t,(n,s) in INTEGERS.items()}
    result.update({t:describe("scalar",1,1,True) for t in ("Bool","Unit")})
    return result


def array_parts(t):
    if not t.startswith("Array<") or not t.endswith(">"):
        return None
    parts=t[6:-1].rsplit(",",1)
    check(len(parts)==2 and bool(parts[0]) and re.fullmatch(r"[1-9][0-9]{0,19}",parts[1]),
          "InvalidArrayLength",t)
    return parts[0],int(parts[1])


def leaf_type(t, regions=False):
    constructors=("Slice<","Vec<","Ref<","Mut<","Raw<") if regions else ("Slice<","Vec<")
    while True:
        parts=array_parts(t)
        if parts:
            t=parts[0]
        elif t.startswith(constructors) and t.endswith(">"):
            t=t[t.index("<")+1:-1]
        else:
            return t


def substitute_type(t, env, regions=False):
    parts=array_parts(t)
    if parts:
        return f"Array<{substitute_type(parts[0],env,regions)},{parts[1]}>"
    constructors=("Slice<","Vec<","Ref<","Mut<","Raw<") if regions else ("Slice<","Vec<")
    if t.startswith(constructors) and t.endswith(">"):
        stem,element=t[:-1].split("<",1)
        return stem+"<"+substitute_type(element,env,regions)+">"
    return env.get(t,t)


def layout(program, t, active, declaration=None):
    parts=array_parts(t)
    if parts:
        element,length=parts
        child=program.layout(element,active)
        check(child["kind"]!="slice","BorrowEscape",t)
        return describe("array",child["size"]*length,child["align"],child["copy"],element=element,length=length)
    if t.startswith(("Vec<","Slice<")) and t.endswith(">"):
        stem,element=t[:-1].split("<",1)
        child=program.layout(element,active)
        check(child["kind"]!="slice","BorrowEscape",t)
        return describe(stem.lower(),24 if stem=="Vec" else 16,8,False,element=element)
    check(declaration is not None or t in program.decls,"UnknownType",t)
    decl=program.decls[t] if declaration is None else declaration
    tag="fields" if "fields" in decl else "variants"
    children=[program.layout(child,active) for _,child in decl[tag]]
    check(all(x["kind"]!="slice" for x in children),"BorrowEscape",t)
    copy=all(x["copy"] for x in children)
    layout_mode=decl.get("layout","native")
    if tag=="variants":
        check(layout_mode=="native","InvalidLayout",t)
        alignment=max(4,*(x["align"] for x in children))
        offset=aligned(4,alignment)
        size=aligned(offset+max(x["size"] for x in children),alignment)
        return describe("sum",size,alignment,copy,variants=decl[tag],payloadOffset=offset,tagBytes=4)
    offsets=[]
    end=0
    alignment=max(x["align"] for x in children)
    explicit=isinstance(layout_mode,dict)
    if explicit:
        check(set(layout_mode)=={"size","align","offsets"} and isinstance(layout_mode["offsets"],list)
              and len(layout_mode["offsets"])==len(children),"InvalidLayout",t)
        requested=layout_mode["align"]
        supported=(1,2,4,8,16) if getattr(program,"machine_model",False) else (1,2,4,8)
        check(type(requested) is int and requested in supported and requested>=alignment,"LayoutAlignment",t)
        alignment=requested
    else:
        check(layout_mode in ("native","C","packed"),"InvalidLayout",t)
        if layout_mode=="packed":
            alignment=1
        if layout_mode=="C":
            check(all(c_compatible(program,child) for _,child in decl[tag]),"IncompatibleCLayout",t)
    for i,child in enumerate(children):
        natural=child["align"]
        offset=layout_mode["offsets"][i] if explicit else aligned(end,1 if layout_mode=="packed" else natural)
        check(type(offset) is int and offset>=end,"LayoutOverlap",t)
        check(layout_mode=="packed" or offset%natural==0,"LayoutAlignment",t)
        offsets.append(offset)
        end=offset+child["size"]
    size=layout_mode["size"] if explicit else aligned(end,alignment)
    check(type(size) is int and size>=end and size%alignment==0,"InvalidLayoutSize",t)
    return describe("record",size,alignment,copy,fields=decl[tag],offsets=offsets,representation=layout_mode)


def c_compatible(program,t):
    desc=program.types[t]
    if desc["kind"] in ("abi-value","fnptr"):
        return True
    if desc["kind"]=="array":
        return c_compatible(program,desc["element"])
    return t in INTEGERS or t=="Bool" or desc.get("representation")=="C"
