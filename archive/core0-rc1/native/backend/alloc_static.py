"""Materialize canonical Core0 static initializers into read-only AMD64 object images."""
STATIC = '''
def bpHexDigit(n):
    return 48+n if n<10 else 87+n

def bpByteHex(dst,byte):
    hi=0
    while byte>=16:
        byte=byte-16
        hi=hi+1
    wr(dst,bpHexDigit(hi))
    wr(dst+1,bpHexDigit(byte))
    return 0

def bpWrite(dst,n,width):
    remain=n
    for i in range(4):
        power=16777216 if i==0 else (65536 if i==1 else (256 if i==2 else 1))
        byte=0
        if power==1:
            byte=remain
        else:
            while remain>=power:
                remain=remain-power
                byte=byte+1
        if 3-i<width:
            bpByteHex(dst+(3-i)*2,byte)
    return 0

def bpStaticNode(oir,t,v,ptr,pending):
    if jKind(t)==STRING:
        if not jEqual(t,"Unit"):
            name="bool" if jEqual(t,"Bool") else ("u8" if jEqual(t,"U8") else "u32")
            bpWrite(ptr,jNum(jGet(v,name)),bpSize(oir,t))
    elif jGet(t,"array"):
        et=jGet(t,"element")
        stride=bpSize(oir,et)*2
        items=jGet(v,"array")
        for i in range(jLen(items)):
            jPush(pending,[et,jAt(items,i),jUint(ptr+i*stride)])
    elif jGet(t,"nominal"):
        d=bpDecl(oir,t)
        if jEqual(jGet(d,"kind"),"enum"):
            variants=jGet(d,"variants")
            for i in range(jLen(variants)):
                if jEqual(jAt(variants,i),jGet(v,"variant")):
                    bpWrite(ptr,i,4)
                    return 0
            return bpFault(2)
        else:
            for f in values(jGet(v,"fields")):
                name=jGet(f,"field")
                target=ptr+bpFieldOffset(oir,t,name)*2
                jPush(pending,[bpFieldType(oir,t,name),jGet(f,"value"),jUint(target)])
    else:
        form=jGet(t,"result")
        err=jGet(v,"err")
        if bpSmallForm(form):
            n=bpErrorTag(form,err) if err else jNum(jGet(jGet(v,"ok"),"u8"))
            bpWrite(ptr,n,4)
        elif err:
            bpWrite(ptr,bpErrorTag(form,err),1)
        else:
            jPush(pending,[bpPayloadType(form),jGet(v,"ok"),jUint(ptr+8)])
    return 0

def bpStaticImage(oir,d):
    t=jGet(d,"type")
    size=bpSize(oir,t)
    if size>(PLIMIT-rd(POOL)):
        return bpFault(1)
    n=size*2
    ptr=jAlloc(n)
    if not ptr:
        return 0
    for i in range(n):
        save(ptr,i,48)
    pending=[[t,jGet(d,"initial"),jUint(ptr)]]
    i=0
    while i<jLen(pending):
        if rd(FAULT):
            return 0
        next=jAt(pending,i)
        i=i+1
        bpStaticNode(oir,jAt(next,0),jAt(next,1),jNum(jAt(next,2)),pending)
    k=jGet(d,"key")
    return {"id":k,"symbol":bmSymbol("aura_d_",k),"alignment":jUint(bpAlign(oir,t)),"size":jUint(size),"bytes":jNode(STRING,ptr,n)}

def bpStatics(oir):
    out=[]
    for d in values(jGet(oir,"types")):
        if jEqual(jGet(d,"kind"),"static"):
            jPush(out,bpStaticImage(oir,d))
    return out
'''
