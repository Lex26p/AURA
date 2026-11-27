"""Bounded scalar x86-64 decoder for the frozen Core0 profile (Intel SDM, Vol. 2).

This module reads only bytes. It has no assembler, loader, code emitter, or compiler
imports. A decoded relative target is the next offset plus the signed displacement.
"""
from dataclasses import dataclass
from .common import Issue

REGS=(("al","cl","dl","bl","spl","bpl","sil","dil"),("ax","cx","dx","bx","sp","bp","si","di"),
      ("eax","ecx","edx","ebx","esp","ebp","esi","edi"),("rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi"))
WIDTHS=(8,16,32,64)
SIZES={8:"BYTE",16:"WORD",32:"DWORD",64:"QWORD"}
COND={2:"b",3:"ae",4:"e",5:"ne",6:"be",7:"a",8:"s"}
BRANCH=frozenset(("jmp","call","je","jne","jb","ja","js"))
SET=frozenset(("sete","setne","setb","setbe","seta","setae"))
REG_WIDTH={name:width for width,names in zip(WIDTHS,REGS) for name in names}
REG_WIDTH.update({f"r{i}"+end:w for i in range(8,16) for w,end in zip(WIDTHS,("b","w","d",""))})


def unsupported(reason):
    raise Issue("UnsupportedMachineEncoding",reason,status="Unknown")


def reg(n,width,rex):
    if n<8:
        if width==8 and not rex and n>=4:
            unsupported("high byte register outside Core0")
        return REGS[WIDTHS.index(width)][n]
    return "r"+str(n)+{8:"b",16:"w",32:"d",64:""}[width]


@dataclass(frozen=True)
class Instruction:
    offset: int
    end: int
    mnemonic: str
    operands: tuple
    displacement: int | None


class Reader:
    def __init__(self,data,start):
        self.data,self.off,self.start=data,start,start
        self.rex=0
        self.fix=None

    def take(self,n,signed=False):
        end=self.off+n
        if end>len(self.data) or end-self.start>15:
            unsupported("truncated or oversized instruction at "+str(self.start))
        v=int.from_bytes(self.data[self.off:end],"little",signed=signed)
        self.off=end
        return v

    def relative(self,n):
        self.fix=self.off
        delta=self.take(n,True)
        return "@"+str(self.off+delta)

    def modrm(self,width,dest_width=None,grouped=False):
        byte=self.take(1)
        mod,op,rm=byte>>6,(byte>>3)&7,byte&7
        bbit=self.rex&1
        rr=None if grouped else reg(op+((self.rex>>2)&1)*8,dest_width or width,self.rex)
        if mod==3:
            return op,rr,reg(rm+bbit*8,width,self.rex)
        if rm==4:
            sib=self.take(1)
            idx=(sib>>3)&7
            if idx!=4 or self.rex&2 or sib>>6 or (sib&7)==5 and mod==0:
                unsupported("unregistered scaled index, absolute base, or redundant SIB scale")
            base=reg((sib&7)+bbit*8,64,self.rex)
        elif rm==5 and mod==0:
            base="rip"; self.fix=self.off
        else:
            base=reg(rm+8*bbit,64,self.rex)
        size=4 if mod==2 or base=="rip" else 1 if mod==1 else 0
        displacement=self.take(size,True) if size else 0
        term=(f"{displacement:+d}" if displacement else "")
        return op,rr,f"{SIZES[width]} PTR [{base}{term}]"


def decode_one(data,start=0):
    r=Reader(data,start)
    op=r.take(1)
    w=32
    if op==0x66:
        w=16;op=r.take(1)
    if 0x40<=op<=0x4f:
        r.rex=op
        if op&8: w=64
        op=r.take(1)
    def done(name,*args):
        return Instruction(start,r.off,name,tuple(map(str,args)),r.fix)
    if op==0xf3 and not r.rex and w==32 and r.take(1)==0xa4:
        return done("rep movsb")
    if op==0xc3 and not r.rex and w==32:
        return done("ret")
    if 0x50<=op<=0x5f and w==32:
        return done("pop" if op&8 else "push",reg((op&7)+(r.rex&1)*8,64,r.rex))
    if op in (0xe8,0xe9,0xeb) and w==32 and not r.rex:
        return done("call" if op==0xe8 else "jmp",r.relative(1 if op==0xeb else 4))
    if 0x70<=op<=0x7f and w==32 and not r.rex:
        name="j"+COND.get(op&15,"?")
        if name in BRANCH:
            return done(name,r.relative(1))
        unsupported("conditional branch outside Core0")
    if op==0x0f:
        b=r.take(1)
        if b==0x05 and w==32 and not r.rex:
            return done("syscall")
        if 0x80<=b<=0x8f and w==32 and not r.rex:
            name="j"+COND.get(b&15,"?")
            if name in BRANCH: return done(name,r.relative(4))
        if 0x90<=b<=0x9f:
            name="set"+COND.get(b&15,"?")
            group,_,arg=r.modrm(8,grouped=True)
            if name in SET and group==0: return done(name,arg)
        if b in (0xb6,0xb7,0xaf):
            old={0xb6:8,0xb7:16,0xaf:w}[b]
            _,dst,src=r.modrm(old,w)
            if b!=0xaf and old>=w: unsupported("invalid extension width")
            return done("imul" if b==0xaf else "movzx",dst,src)
        unsupported("unsupported two-byte instruction at "+str(start))
    if op in (0x88,0x89,0x8a,0x8b,0x8d):
        sz=8 if op in (0x88,0x8a) else w
        _,rr,rm=r.modrm(sz)
        if op==0x8d:
            if "[" not in rm or w!=64: unsupported("Core0 lea requires 64-bit address")
            return done("lea",rr,rm[rm.index("["):])
        return done("mov",*( (rr,rm) if op&2 else (rm,rr) ))
    if 0xb0<=op<=0xbf:
        width=w if op&8 else 8
        return done("mov",reg((op&7)+(r.rex&1)*8,width,r.rex),r.take(width//8))
    families={0x00:"add",0x28:"sub",0x30:"xor",0x38:"cmp",0x84:"test"}
    if (op&0xfc) in families and (op&0xfc)!=0x84 or op in (0x84,0x85):
        _,rr,rm=r.modrm(w if op&1 else 8)
        return done(families[op&0xfc],*( (rr,rm) if op&2 else (rm,rr) ))
    accum={0x04:"add",0x2c:"sub",0x34:"xor",0x3c:"cmp",0xa8:"test"}
    if op&0xfe in accum:
        width=w if op&1 else 8
        return done(accum[op&0xfe],reg(0,width,r.rex),r.take(min(4,width//8),width==64))
    if op in (0xc6,0xc7,0x80,0x81,0x83,0xf6,0xf7):
        width=8 if op in (0xc6,0x80,0xf6) else w
        group,_,rm=r.modrm(width,grouped=True)
        if op in (0xc6,0xc7,0xf6,0xf7):
            if group!=0: unsupported("unregistered group opcode")
            name="test" if op>=0xf6 else "mov"
        else:
            name={0:"add",5:"sub",6:"xor",7:"cmp"}.get(group)
            if not name: unsupported("unregistered arithmetic group")
        amount=1 if op==0x83 else min(4,width//8)
        return done(name,rm,r.take(amount,op==0x83 or width==64))
    if op in (0x69,0x6b):
        _,rr,rm=r.modrm(w)
        return done("imul",rr,rm,r.take(1 if op==0x6b else min(4,w//8),True))
    if op in (0xd0,0xd1,0xd2,0xd3,0xc0,0xc1):
        group,_,rm=r.modrm(w if op&1 else 8,grouped=True)
        if group not in (4,5): unsupported("unregistered shift group")
        amount=r.take(1) if op in (0xc0,0xc1) else "cl" if op in (0xd2,0xd3) else 1
        return done("shl" if group==4 else "shr",rm,amount)
    unsupported(f"unqualified opcode {op:02x} at {start}")


def decode(data):
    rows=[]
    offset=0
    while offset<len(data):
        if len(rows)>=200000:
            raise Issue("ResourceLimit","machine instruction count",status="Unknown")
        row=decode_one(data,offset)
        rows.append(row);offset=row.end
    return rows
