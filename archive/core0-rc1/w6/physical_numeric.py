"""Read the physical checked-arithmetic subgraph as a small x86 bit-vector machine.

The only inputs to this evaluator are physical homes, MIR operands and frozen
numeric contracts. No W4 selection rule or addressing helper is called.
"""
import re
from .canonical import demand, equal, FORMS

MASK = (1 << 64) - 1
ALIASES = {}
for family, names in {
    "rax":("rax","eax","ax","al"),"rbx":("rbx","ebx","bx","bl"),"rcx":("rcx","ecx","cx","cl"),
    "rdx":("rdx","edx","dx","dl"),"rdi":("rdi","edi","di","dil"),"rsi":("rsi","esi","si","sil"),
    **{f"r{i}":(f"r{i}",f"r{i}d",f"r{i}w",f"r{i}b") for i in range(8,16)}
}.items():
    for bits,name in zip((64,32,16,8),names):
        ALIASES[name]=(family,bits)
STACK = re.compile(r"(BYTE|WORD|DWORD|QWORD) PTR \[rbp-(\d+)\]")


class CPU:
    def __init__(self, plan, path):
        self.plan, self.path = plan, path
        self.regs, self.slots = {}, {}
        self.zf, self.cf = False, False

    def place(self, op):
        if op in ALIASES:
            root,bits=ALIASES[op]
            return self.regs,root,bits
        m=STACK.fullmatch(op)
        demand(m,"MachineNumericOperand",self.path,observed=op)
        return self.slots,int(m[2]),{"BYTE":8,"WORD":16,"DWORD":32,"QWORD":64}[m[1]]

    def read(self, op):
        if op.isdecimal():
            return int(op)
        store,root,bits=self.place(op)
        demand(root in store,"MachineReadUndefined",self.path,observed=op)
        return store[root] & ((1<<bits)-1)

    def write(self, op, val):
        store,root,bits=self.place(op)
        mask=(1<<bits)-1
        keep=store.get(root,0)&~mask if store is self.regs and bits<32 else 0
        store[root]=keep|(val&mask)

    def home(self, vid):
        h=self.plan["values"][vid]
        if h["kind"]=="reg":
            return self.regs,h["reg"]
        if h["kind"]=="stack":
            return self.slots,self.plan["slots"][h["slot"]]["offset"]
        return None,None

    def run(self, blocks, head, at, node):
        current=head
        i=at
        for _ in range(100):
            seq=current["instructions"]
            if i >= len(seq) or seq[i]["dependencyRef"]!=node:
                return
            tok=seq[i]; op=tok["mnemonic"]; args=tok["operands"]; i+=1
            if op in ("mov","movzx"):
                self.write(args[0],self.read(args[1]))
            elif op in ("add","sub","imul","shl","shr","cmp","test","xor"):
                a,b=(self.read(x) for x in args)
                bits=self.place(args[0])[2]
                if op=="add": value=a+b
                elif op in ("cmp","sub"): value=a-b
                elif op=="imul": value=a*b
                elif op=="shl": value=a<<(b%bits)
                elif op=="shr": value=a>>(b%bits)
                elif op=="test": value=a&b
                else: value=a^b
                self.zf=(value&((1<<bits)-1))==0
                self.cf=value<0 or value>=(1<<bits)
                if op not in ("cmp","test"):
                    self.write(args[0],value)
            elif op.startswith(("j","set")):
                cond = op[1:] if op.startswith("j") else op[3:]
                truth = {"mp":True,"b":self.cf,"ae":not self.cf,"e":self.zf,"ne":not self.zf,
                         "a":not self.cf and not self.zf,"be":self.cf or self.zf}
                demand(cond in truth,"MachinePredicate",self.path,observed=op)
                if op.startswith("set"):
                    self.write(args[0],int(truth[cond]))
                elif truth[cond]:
                    demand(args[0] in blocks,"MachineBranch",self.path,observed=args[0])
                    current=blocks[args[0]]; i=0
            else:
                demand(False,"MachineNumericInstruction",self.path,observed=op)
        demand(False,"MachineNumericCycle",self.path)


def sample(node,plan,blocks,head,at,path):
    op=node["opcode"].split(".")
    width, action=op[:2]
    top=255 if width=="u8" else (1<<32)-1
    if action=="convert":
        cases=[(n,) for n in (0,1,254,255,256,257,top)]
    elif len(node["operands"])==1:
        cases=[(n,) for n in (0,1,top)]
    else:
        cases=[(0,0),(0,1),(1,0),(1,top),(top,1),(top,top),(top-1,1),
               (top//2+1,top//2+1),(top//2,2),(16 if width=="u8" else 65536,)*2]
    n=0
    for case in cases:
        env=CPU(plan,path)
        values={}
        for operand,seed in zip(node["operands"],case,strict=True):
            vid=operand["value"]; h=plan["values"][vid]
            if h["kind"]=="literal":
                val=next(iter(h["value"].values()))
            else:
                val=values.setdefault(vid,seed)
                store,key=env.home(vid)
                store[key]=val
            values[vid]=val
        a,*rest=[values[row["value"]] for row in node["operands"]]; b=rest[0] if rest else 0
        if action in ("convert","widen"): exact=a
        elif action=="add": exact=a+b
        elif action=="mul": exact=a*b
        elif action=="sub": exact=a-b
        else:
            exact=int({"lt":a<b,"le":a<=b,"gt":a>b,"ge":a>=b,"eq":a==b,"ne":a!=b}[action])
        t=node["type"]
        if isinstance(t,dict):
            form=FORMS[t["result"]]
            limit=255 if form["payload"]=="U8" else 0xffffffff
            if not 0<=exact<=limit:
                error="Underflow" if exact<0 else "OutOfRange" if action=="convert" else "Overflow"
                expected=form["err"][error]
            else:
                expected=exact if form["codec"]=="eax.u8-overflow/1" else exact<<32
        else:
            expected=exact
        env.run(blocks,head,at,node["id"])
        store,key=env.home(node["result"])
        equal(store.get(key),expected,"MachineNumericResult",path+"/"+str(list(values.values())))
        n+=1
    return n

