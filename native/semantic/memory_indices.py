"""Core0 arithmetic on logical leaf offsets in zero-sized nested aggregates.

Intervals use the same canonical unsigned decimal strings as SIR/1.
Multiplication only needs a U32 array length. Address arity and physical byte
layout remain distinct, including when an element occupies zero bytes.
"""

INDICES = '''
def mDecLess(a,b):
    x=jLen(a)
    y=jLen(b)
    if x!=y:
        return x<y
    return jCmp(a,b)==1

def mDigit(s,i):
    return cell(jNum(s),i)-48

def mEmitDigit(dest,i,total):
    carry=0
    while total>=10:
        total=total-10
        carry=carry+1
    save(dest,i,48+total)
    return carry

def mDecFinish(dest,n,carry):
    if carry:
        wr(dest,48+carry)
        return jNode(STRING,dest,n+1)
    return jNode(STRING,dest+1,n)

def mDecAdd(a,b):
    if jEqual(a,"0"):
        return b
    if jEqual(b,"0"):
        return a
    x=jLen(a)
    y=jLen(b)
    n=x if x>y else y
    dest=jAlloc(n+1)
    if not dest:
        return 0
    i=n
    carry=0
    while i:
        total=carry
        if x:
            x=x-1
            total=total+mDigit(a,x)
        if y:
            y=y-1
            total=total+mDigit(b,y)
        carry=mEmitDigit(dest,i,total)
        i=i-1
    return mDecFinish(dest,n,carry)

def mDecScale(a,digit):
    if not digit or jEqual(a,"0"):
        return "0"
    if digit==1:
        return a
    n=jLen(a)
    dest=jAlloc(n+1)
    if not dest:
        return 0
    i=n
    carry=0
    while i:
        carry=mEmitDigit(dest,i,mDigit(a,i-1)*digit+carry)
        i=i-1
    return mDecFinish(dest,n,carry)

def mDecTimes(a,n):
    if not n:
        return "0"
    if n==1:
        return a
    factor=jNumStr(n)
    result="0"
    for i in range(jLen(factor)):
        if not jEqual(result,"0"):
            result=jStrCat(result,"0")
        result=mDecAdd(result,mDecScale(a,mDigit(factor,i)))
    return result
'''
