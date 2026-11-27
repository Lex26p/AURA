"""Core0 rendering of the closed W4 Intel assembly representation."""
from native.semantic.memory_codegen import functions
from w4.isa import IDS
from .abi import ERROR


def definitions():
    mnemonics=" or ".join(f'jEqual(name,{name!r})' for name in sorted(IDS))
    return functions(SOURCE.replace("KNOWN_MNEMONIC",mnemonics),ERROR)


SOURCE=r'''
def bjFail(code,rule):
    if not rd(5):
        wr(5,code)
        wr(15,rule)
    return 0

def bjNegative(magnitude):
    return jNode(11,magnitude,0)

def bjWide(decimal):
    return jNode(12,decimal,0)

def bSlice(s,start,n):
    if jKind(s)!=3 or start>jLen(s) or n>jLen(s)-start:
        return bjFail(InvalidMachineOperand,"bounded byte slice")
    return jNode(3,jNum(s)+start,n)

def baSymbol(s,prefix):
    if jKind(s)!=3 or not jPrefix(s,prefix) or jLen(s)<=jLen(prefix):
        return 0
    for i in range(jLen(s)-jLen(prefix)):
        ch=rd(jNum(s)+jLen(prefix)+i)
        if not (ch>=48 and ch<=57 or ch>=65 and ch<=90 or ch>=97 and ch<=122 or ch==95):
            return 0
    return 1

def baDigest(s):
    if jKind(s)!=3 or jLen(s)!=71 or not jPrefix(s,"sha256:"):
        return 0
    for i in range(64):
        ch=rd(jNum(s)+7+i)
        if not (ch>=48 and ch<=57 or ch>=97 and ch<=102):
            return 0
    return 1

def baOperand(s):
    if jKind(s)!=3 or not jLen(s) or jLen(s)>2048:
        return 0
    for i in range(jLen(s)):
        ch=rd(jNum(s)+i)
        if not (ch>=48 and ch<=57 or ch>=65 and ch<=90 or ch>=97 and ch<=122 or ch==95 or ch==46 or ch==91 or ch==93 or ch==43 or ch==45 or ch==32):
            return 0
    return 1

def baMnemonic(name):
    return KNOWN_MNEMONIC

def baOp(out,node):
    name=jGet(node,"mnemonic")
    if not baMnemonic(name):
        return bjFail(InvalidInstruction,"closed machine mnemonic")
    jPush(out,"    ")
    jPush(out,name)
    operands=jGet(node,"operands")
    for i in range(jLen(operands)):
        operand=jAt(operands,i)
        if not baOperand(operand):
            return bjFail(InvalidMachineOperand,"closed assembly operand")
        jPush(out,", " if i else " ")
        jPush(out,operand)
    jPush(out,"\n")
    return 0

def baSize(out,sym):
    jPush(out,".size ")
    jPush(out,sym)
    jPush(out,", .-")
    jPush(out,sym)
    jPush(out,"\n")
    return 0

def baFunction(out,fn):
    sym=jGet(fn,"symbol")
    if not baSymbol(sym,"aura_f_"):
        return bjFail(InvalidSymbol,"function assembly symbol")
    jPush(out,".globl ")
    jPush(out,sym)
    jPush(out,"\n.type ")
    jPush(out,sym)
    jPush(out,", @function\n")
    jPush(out,sym)
    jPush(out,":\n")
    for block in values(jGet(fn,"blocks")):
        label=jGet(block,"label")
        if not baSymbol(label,".L"):
            return bjFail(InvalidSymbol,"machine block label")
        jPush(out,label)
        jPush(out,":\n")
        for node in values(jGet(block,"instructions")):
            baOp(out,node)
            if rd(5):
                return 0
    return baSize(out,sym)

def baBytes(out,data):
    column=0
    pos=0
    while pos<jLen(data):
        for i in range(2):
            digit=rd(jNum(data)+pos+i)
            if not (digit>=48 and digit<=57 or digit>=97 and digit<=102):
                return bjFail(InvalidStatic,"lowercase static bytes")
        jPush(out,", " if column else "    .byte ")
        jPush(out,"0x")
        jPush(out,bSlice(data,pos,2))
        pos=pos+2
        column=column+1
        if column==32 or pos==jLen(data):
            jPush(out,"\n")
            column=0
    return 0

def baStatic(out,data):
    sym=jGet(data,"symbol")
    if not baSymbol(sym,"aura_d_"):
        return bjFail(InvalidSymbol,"static assembly symbol")
    a=jNum(jGet(data,"alignment"))
    size=jNum(jGet(data,"size"))
    raw=jGet(data,"bytes")
    if not (a==1 or a==2 or a==4 or a==8) or size>2147483647 or jLen(raw)!=2*size:
        return bjFail(InvalidStatic,"static size and alignment")
    jPush(out,".balign ")
    jPush(out,jNumStr(a))
    jPush(out,"\n.globl ")
    jPush(out,sym)
    jPush(out,"\n.hidden ")
    jPush(out,sym)
    jPush(out,"\n.type ")
    jPush(out,sym)
    jPush(out,", @object\n")
    jPush(out,sym)
    jPush(out,":\n")
    baBytes(out,raw)
    baSize(out,sym)
    if not size:
        jPush(out,"    .byte 0\n")
    return 0

def baEmit(mir):
    if not baDigest(jGet(mir,"mirHash")) or not baDigest(jGet(mir,"oirHash")) or not baDigest(jGet(mir,"revision")):
        return bjFail(InvalidMIR,"machine generation identity")
    out=[]
    jPush(out,"# AURA MIR/1 ")
    jPush(out,jGet(mir,"mirHash"))
    jPush(out,"\n# OIR ")
    jPush(out,jGet(mir,"oirHash"))
    jPush(out,"\n# revision ")
    jPush(out,jGet(mir,"revision"))
    jPush(out,"\n.intel_syntax noprefix\n.text\n")
    for fn in values(jGet(mir,"functions")):
        baFunction(out,fn)
        if rd(5):
            return 0
    statics=jGet(mir,"statics")
    if jLen(statics):
        jPush(out,".section .rodata\n")
        for row in values(statics):
            baStatic(out,row)
    jPush(out,'.section .note.GNU-stack,"",@progbits\n')
    return out
'''
