"""Check storage transfers against the OIR value table, independently of instruction selection."""
from w3.wire import Problem, same
from .isa import REG, static_symbol
from .layout import declaration, field_layout, layout

SIZE = {1:"BYTE",2:"WORD",4:"DWORD",8:"QWORD"}
ALIAS = {(family,bits//8):name for name,(family,bits) in REG.items()}


def ins(op,*args):
    return (op,*args)


class Transfers:
    def __init__(self,machine,source,oir):
        self.p=machine["plan"]
        self.types={v["id"]:v["type"] for v in source["values"]}
        self.oir=oir
        self.exit=next(b["label"] for b in machine["blocks"] if b["role"]=="epilogue")

    def slot(self,name):
        return "[rbp-"+str(self.p["slots"][name]["offset"])+"]"

    def home(self,v):
        return self.slot(self.p["values"][v]["slot"])

    def bytes(self,t):
        return layout(t,self.oir)[0]

    def record(self,t):
        return isinstance(t,dict) and ("array" in t or "nominal" in t and declaration(t,self.oir)["kind"]=="record")

    def load(self,width,address,register):
        if not width: return []
        return [ins("movzx" if width<4 else "mov",ALIAS[register,max(4,width)],SIZE[width]+" PTR "+address)]

    def get(self,v,reg):
        t=self.types[v]; h=self.p["values"][v]
        if t=="Unit": return [ins("xor",ALIAS[reg,4],ALIAS[reg,4])]
        w=self.bytes(t)
        if h["kind"]=="literal":
            return [ins("mov",ALIAS[reg,4],str(int(next(iter(h["value"].values())))))]
        if h["kind"]=="reg":
            return [ins("mov",ALIAS[reg,max(4,w)],ALIAS[h["reg"],max(4,w)])]
        return self.load(w,self.home(v),reg)

    def put(self,v,reg):
        t=self.types[v]; h=self.p["values"][v]
        if t=="Unit": return []
        w=self.bytes(t)
        if h["kind"]=="reg":
            return [ins("mov",ALIAS[h["reg"],max(4,w)],ALIAS[reg,max(4,w)])]
        return [ins("mov",SIZE[w]+" PTR "+self.home(v),ALIAS[reg,w])]

    def place(self,v,register):
        t=self.types[v]
        if isinstance(t,dict) and ("place" in t or "ref" in t):
            return self.get(v,register)
        return [ins("lea",register,self.home(v))]

    @staticmethod
    def bulk(w):
        return [ins("mov","ecx",str(w)),ins("rep movsb")] if w else []

    def store(self,v,offset=0):
        t=self.types[v]
        if t=="Unit": return []
        target="[r10"+("+"+str(offset) if offset else "")+"]"
        if self.record(t):
            return [ins("lea","rsi",self.home(v)),ins("lea","rdi",target),*self.bulk(self.bytes(t))]
        w=self.bytes(t)
        return self.get(v,"rax")+[ins("mov",SIZE[w]+" PTR "+target,ALIAS["rax",w])]

    def fetch(self,out):
        t=self.types[out]
        if t=="Unit": return []
        w=self.bytes(t)
        if self.record(t):
            return [ins("mov","rsi","r10"),ins("lea","rdi",self.home(out)),*self.bulk(w)]
        return self.load(w,"[r10]","rax")+self.put(out,"rax")

    def returns(self,vid):
        if vid is None or self.types[vid]=="Unit":
            return [ins("jmp",self.exit)]
        t=self.types[vid]
        hidden=self.p["hiddenResult"]
        if self.record(t):
            path=self.slot(hidden)
            return [ins("lea","rsi",self.home(vid)),*self.load(8,path,"rdi"),*self.bulk(self.bytes(t)),
                    *self.load(8,path,"rax"),ins("jmp",self.exit)]
        seq=self.get(vid,"rax")
        if hidden is not None:
            seq+=self.load(8,self.slot(hidden),"r10")+[ins("mov","QWORD PTR [r10]","rax"),ins("mov","rax","r10")]
        return seq+[ins("jmp",self.exit)]

    def expected(self,n):
        op=n["opcode"]; out=n["result"]; v=[x["value"] for x in n["operands"]]; a=n["args"]
        if op in ("return","return.unit"):
            return self.returns(v[0] if v else None)
        if op=="borrow.end": return []
        if op in ("borrow.read","borrow.write"):
            return self.place(v[0],"rax")+self.put(out,"rax")
        if op in ("copy","move"):
            t=self.types[out]
            if t=="Unit": return []
            if self.record(t):
                return self.place(v[0],"rsi")+[ins("lea","rdi",self.home(out)),*self.bulk(self.bytes(t))]
            if isinstance(self.types[v[0]],dict) and "place" in self.types[v[0]]:
                return self.get(v[0],"r10")+self.load(self.bytes(t),"[r10]","rax")+self.put(out,"rax")
            return self.get(v[0],"rax")+self.put(out,"rax")
        if op=="stack.place":
            return [ins("lea","rax",self.slot(self.p["objects"][out])),*self.put(out,"rax")]
        if op=="static.place":
            addr=a[0]
            keys=[d["key"] for d in self.oir["types"] if d["kind"]=="static" and d["key"][1:]==[addr["module"],addr["def"]]]
            if len(keys)!=1: raise Problem("InvalidOrigin","ambiguous static definition")
            return [ins("lea","rax","[rip+"+static_symbol(keys[0])+"]"),*self.put(out,"rax")]
        if op=="ref.load": return self.place(v[0],"r10")+self.fetch(out)
        if op=="ref.store": return self.place(v[0],"r10")+self.store(v[1])
        if op in ("array.make","record.make"):
            t=self.types[out]
            seq=[ins("lea","r10",self.home(out))]
            for i,vid in enumerate(v):
                offset=(i*self.bytes(t["element"]) if op=="array.make" else field_layout(t,a[1][i]["field"],self.oir)[0])
                seq+=self.store(vid,offset)
            return seq
        if op=="record.field":
            t=self.types[v[0]]
            offset=field_layout(t,a[1],self.oir)[0]
            return self.place(v[0],"rax")+([ins("mov","r11d",str(offset)),ins("add","rax","r11")] if offset else [])+self.put(out,"rax")
        if op=="enum.make":
            ordinal=declaration(self.types[out],self.oir)["variants"].index(a[1])
            return [ins("mov","eax",str(ordinal)),*self.put(out,"rax")]
        return None


def check_transfers(mf,sf,oir):
    t=Transfers(mf,sf,oir)
    source_blocks={b["id"]:b for b in sf["blocks"]}
    edges={e["id"]:e for e in sf["edges"]}
    starts={b["sourceBlock"]:b["label"] for b in mf["blocks"] if b["role"]=="source"}
    found={}
    for b in mf["blocks"]:
        items=b["instructions"]
        ops=[ins(i["mnemonic"],*i["operands"]) for i in items]
        if b["role"]=="edge":
            e=edges[b["edge"]]; slots=t.p["edgeTemps"][e["id"]]
            expected=[]
            for vid,slot in zip(e["arguments"],slots,strict=True):
                if slot is not None:
                    expected.extend([ins("lea","r10",t.slot(slot)),*t.store(vid)])
            for vid,slot in zip(source_blocks[e["to"]]["parameters"],slots,strict=True):
                if slot is not None:
                    expected.extend([ins("lea","r10",t.slot(slot)),*t.fetch(vid)])
            expected.append(ins("jmp",starts[e["to"]]))
            same(ops,expected,"simultaneous edge assignment uses distinct snapshot slots and correct destination",
                 b["id"],"InvalidTransition")
        elif b["role"] not in ("epilogue","prologue"):
            for i,op in zip(items,ops,strict=True):
                found.setdefault(i["origin"]["oirNode"],[]).append(op)
    for b in sf["blocks"]:
        for n in [*b["operations"],b["terminator"]]:
            expected=t.expected(n)
            if expected is not None:
                same(found.get(n["id"],[]),expected,"physical value, memory width, address and destination",
                     "/operations/"+n["id"],"InvalidTransfer")
