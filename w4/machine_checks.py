"""Independent local-machine proofs for stack, calling convention and flag lifetimes."""
from bisect import bisect_right
from collections import Counter, defaultdict

from w3.wire import Problem
from .allocation_check import abi_expectation
from .isa import REG, function_symbol, operand
from .layout import COLORS, indirect, layout


def insist(ok, code, why, where, expected=None, actual=None):
    if not ok:
        raise Problem(code, why, where, expected, actual)


def lanes(tag, size=8):
    return tuple((tag, i) for i in range(size))


def integer(value, size):
    return tuple((value >> (8*i)) & 255 for i in range(size))


class InterfaceState:
    """Byte-lane symbolic state for the bounded copies at one ABI boundary.

    Upper argument-register bits may initially be arbitrary. A dword write clears
    its high half, and MOVZX clears every lane above the actual source width.
    Aggregate copies use abstract ranges so a large record stays a single token.
    """
    def __init__(self, plan, fn, oir, where):
        self.plan = plan
        self.oir = oir
        self.where = where
        self.types = {v["id"]: v["type"] for v in fn["values"]}
        self.regs = {}
        self.mem = {}
        self.copies = []
        self.writes = []
        self.unknown = object()

    def address(self, slot):
        return ("frame", -self.plan["slots"][slot]["offset"])

    def pointer(self, data):
        for address in (data[0][0],) if data and isinstance(data[0],tuple) else ():
            if data == lanes(address) and isinstance(address, tuple) and address[0] in ("frame","input","hidden"):
                return address
        raise Problem("InvalidABI", "copy requires a proven frame or argument address", self.where)

    def memory(self, address, size):
        return tuple(self.mem.get((address[0], address[1]+i), self.unknown) for i in range(size))

    def store(self, address, data):
        for i, byte in enumerate(data):
            self.mem[address[0], address[1]+i] = byte

    def addr(self, op):
        base, delta = op["base"], op["offset"]
        if base == "rbp":
            return ("frame", delta)
        if base == "rsp":
            return ("frame", delta-self.plan["frameBytes"])
        a, n = self.pointer(self.regs.get(base, ()))
        return a, n + delta

    def get(self, op, size):
        if op["kind"] == "imm":
            return integer(op["value"],size)
        if op["kind"] == "mem":
            return self.memory(self.addr(op),size)
        return self.regs.get(op["name"], (self.unknown,)*8)[:size]

    def put(self, op, data):
        if op["kind"] == "mem":
            address = self.addr(op)
            self.writes.append((address,len(data)))
            self.store(address, data)
            return
        name = op["name"]
        old = self.regs.get(name, (self.unknown,)*8)
        self.regs[name] = data + ((0,)*4 if len(data)==4 else old[len(data):])

    def token(self, vid):
        loc = self.plan["values"][vid]
        t = self.types[vid]
        size = layout(t,self.oir)[0]
        if loc["kind"] == "literal":
            return integer(int(next(iter(loc["value"].values()))), size)
        return lanes(("value",vid),size)

    def home(self, vid, data=None):
        loc = self.plan["values"][vid]
        size = layout(self.types[vid], self.oir)[0]
        if loc["kind"] == "reg":
            reg = loc["reg"]
            if data is None:
                return self.regs.get(reg,(self.unknown,)*8)[:size]
            self.regs[reg] = data + (0,)*(8-size)
        elif loc["kind"] == "stack":
            p = self.address(loc["slot"])
            if data is None:
                return self.memory(p,size)
            self.store(p,data)
        elif data is None:
            return self.token(vid)

    def move(self, i):
        code = i["mnemonic"]
        ops = [operand(t) for t in i["operands"]]
        if code in ("mov","movzx"):
            dst, src = ops
            size = dst["bits"]//8
            source_size = src.get("bits",dst["bits"])//8
            data = self.get(src,source_size)
            insist(len(data) <= size, "InvalidABI", "ABI move widths", self.where)
            self.put(dst,data+(0,)*(size-len(data)))
        elif code == "lea":
            self.put(ops[0],lanes(self.addr(ops[1])))
        elif code == "rep movsb":
            count = self.regs.get("rcx",())
            insist(len(count)==8 and all(type(b) is int for b in count),"InvalidABI","known size of ABI copy",self.where)
            count = int.from_bytes(bytes(count),"little")
            self.copies.append((self.pointer(self.regs["rsi"]),self.pointer(self.regs["rdi"]),count))
            for r in ("rsi","rdi","rcx"):
                self.regs.pop(r,None)
        elif code == "xor" and ops[0] == ops[1] and ops[0]["kind"] == "reg":
            self.put(ops[0],integer(0,ops[0]["bits"]//8))
        else:
            raise Problem("InvalidABI", "unexpected instruction in closed ABI transfer", self.where, actual=code)


def machine_entry(entry, fn, oir, plan, field):
    seq = entry["instructions"]
    frame = plan["frameBytes"]
    expected = [("push",["rbp"]),("mov",["rbp","rsp"])]
    if frame:
        expected.append(("sub",["rsp",str(frame)]))
    actual = [(i["mnemonic"],i["operands"]) for i in seq[:len(expected)]]
    insist(actual==expected,"InvalidFrame","establish RBP and 16-byte-aligned fixed frame",field,expected,actual)
    s = InterfaceState(plan,fn,oir,field)
    for r in COLORS:
        s.regs[r] = lanes(("before",r))
    sig = abi_expectation(fn["signature"],oir)
    if sig["result"] == "hidden":
        s.regs["rdi"] = lanes(("hidden",0))
    wanted = {}
    for j, arg in enumerate(sig["arguments"]):
        if arg["kind"] == "unit":
            continue
        vid = "p:"+arg["id"]
        t = fn["signature"]["parameters"][j]["type"]
        byref = indirect(t,oir)
        size = 8 if byref else layout(t,oir)[0]
        data = lanes(("input",j),8) if byref else s.token(vid)
        wanted[vid] = (byref,data,j)
        if arg["kind"] == "register":
            s.regs[arg["reg"]] = data + (s.unknown,)*(8-size)
        else:
            s.store(("frame",arg["offset"]),data)
    for inst in seq[len(expected):-1]:
        ops = [operand(k) for k in inst["operands"]]
        insist(not ops or ops[0].get("name") not in ("rsp","rbp"),"InvalidFrame",
               "frame and stack registers fixed after prologue reservation",field)
        s.move(inst)
    insist(all(a[0]=="frame" for a,size in s.writes),"InvalidABI","argument capture only writes inside local frame",field)
    for r in set(COLORS)-set(plan["saved"]):
        insist(s.regs[r]==lanes(("before",r)),"InvalidABI","unallocated preserved register is untouched by entry",field,r)
    for r,slot in plan["saved"].items():
        insist(s.memory(s.address(slot),8)==lanes(("before",r)),"InvalidABI","save incoming callee-saved register",field,r)
    if sig["result"] == "hidden":
        insist(s.memory(s.address(plan["hiddenResult"]),8)==lanes(("hidden",0)),
               "InvalidABI","save hidden return address before argument copies",field)
    copies = []
    for vid,(byref,data,j) in wanted.items():
        if byref:
            slot = plan["incomingPointers"][vid[2:]]
            insist(s.memory(s.address(slot),8)==data,"InvalidABI","capture ABI aggregate argument pointer",field,vid)
            size = layout(s.types[vid],oir)[0]
            if size:
                copies.append((("input",j),s.address(plan["values"][vid]["slot"]),size))
        else:
            insist(s.home(vid)==data,"InvalidABI","capture incoming operand in allocated home",field,vid)
            if plan["values"][vid]["kind"]=="reg":
                home = plan["values"][vid]["reg"]
                insist(s.regs[home]==data+(0,)*(8-len(data)),"InvalidABI","canonicalized scalar input register",field,vid)
    insist(Counter(s.copies)==Counter(copies),"InvalidABI","owned incoming aggregate snapshots",field,copies,s.copies)


def machine_exit(block, plan, field):
    seq = block["instructions"]
    tail = [(i["mnemonic"],i["operands"]) for i in seq[-3:]]
    insist(tail==[("mov",["rsp","rbp"]),("pop",["rbp"]),("ret",[])],"InvalidReturn",
           "restore original stack pointer and RBP before RET",field)
    loaded = {}
    for inst in seq[:-3]:
        ops = [operand(s) for s in inst["operands"]]
        insist(inst["mnemonic"]=="mov" and len(ops)==2 and ops[0]["kind"]=="reg" and ops[0]["bits"]==64 and
               ops[1]["kind"]=="mem" and ops[1]["base"]=="rbp" and ops[1]["bits"]==64,
               "InvalidABI","callee-saved restore must be a full-width load",field)
        r = ops[0]["name"]
        insist(r not in loaded,"InvalidABI","one restore per saved register",field,r)
        loaded[r] = -ops[1]["offset"]
    restore = {r:plan["slots"][slot]["offset"] for r,slot in plan["saved"].items()}
    insist(restore==loaded,"InvalidABI","each callee-saved register restored from its matching slot",field,restore,loaded)


def check_call(seq, op, fn, target, oir, plan, field):
    c = abi_expectation(target["signature"],oir)
    s = InterfaceState(plan,fn,oir,field)
    live = set(plan["acrossCalls"][op["id"]])
    arguments = [a["value"] for a in op["operands"]]
    for v in live | set(arguments):
        if not indirect(s.types[v],oir):
            s.home(v,s.token(v))
            continue
        # An out8 is passed by address but may also be used as a packed scalar.
        if isinstance(s.types[v],dict) and "result" in s.types[v]:
            s.home(v,s.token(v))
    seen = 0
    for i in seq:
        if i["mnemonic"] != "call":
            operands = [operand(x) for x in i["operands"]]
            where = operands[0] if operands else {}
            if where.get("kind")=="reg" and where["name"] in COLORS:
                home = plan["values"][op["result"]]
                insist(seen==1 and home.get("reg")==where["name"],"InvalidABI",
                       "only direct result capture writes a colored register in a call slice",field)
            s.move(i)
            continue
        seen += 1
        insist(i["operands"]==[function_symbol(target["id"])],"InvalidCall","call names resolved qualified symbol",field)
        for arg,vid in zip(c["arguments"],arguments,strict=True):
            if arg["kind"]=="unit":
                continue
            typ = s.types[vid]
            if indirect(typ,oir):
                data = lanes(s.address(plan["values"][vid]["slot"]))
            else:
                data = s.token(vid)
            got = s.regs.get(arg["reg"],()) if arg["kind"]=="register" else s.memory(("frame",arg["offset"]-16-plan["frameBytes"]),8)
            insist(got[:len(data)]==data,"InvalidABI","call argument resolves to the original typed operand",field,vid)
        if c["result"]=="hidden":
            slot = plan["values"][op["result"]]["slot"]
            insist(s.regs.get("rdi")==lanes(s.address(slot)),"InvalidABI","first argument is the exact caller result area",field)
        # Invalidate the entire caller-clobbered bank in the witness.
        for r in ("rax","rdi","rsi","rdx","rcx","r8","r9","r10","r11"):
            s.regs.pop(r,None)
        if c["result"]=="direct":
            data = s.token(op["result"])
            s.regs["rax"] = data+(0,)*(8-len(data))
    insist(seen==1,"InvalidCall","exactly one CALL per OIR call",field,1,seen)
    permitted = {(("frame",a["offset"]-16-plan["frameBytes"]),8) for a in c["arguments"] if a["kind"]=="stack"}
    if c["result"]=="direct":
        vid = op["result"]
        data = s.token(vid)
        home = plan["values"][vid]
        insist(s.home(vid)==data,"InvalidABI","preserve ABI return in allocated home",field,vid)
        if home["kind"]=="reg":
            insist(s.regs[home["reg"]]==data+(0,)*(8-len(data)),"InvalidABI","canonicalized scalar return register",field,vid)
        if home["kind"]=="stack":
            permitted.add((s.address(home["slot"]),len(data)))
    insist(all(w in permitted for w in s.writes) and not s.copies,"InvalidABI",
           "argument setup and scalar result capture may only touch the owned ABI destinations",field)
    for v in live:
        t = s.types[v]
        if not indirect(t,oir) or isinstance(t,dict) and "result" in t:
            insist(s.home(v)==s.token(v),"InvalidAllocation","live value survives caller-clobber set and call transfers",
                   field,v)


def return_value(seq, n, fn, oir, plan, field):
    if n["opcode"] == "return.unit" or fn["signature"]["result"]=="Unit":
        insist(len(seq)==1 and seq[0]["mnemonic"]=="jmp","InvalidReturn","Unit publishes no representation",field)
        return
    s = InterfaceState(plan,fn,oir,field)
    vid = n["operands"][0]["value"]
    typ = s.types[vid]
    aggregate = indirect(typ,oir) and "result" not in typ
    hidden = plan["hiddenResult"]
    if hidden:
        s.store(s.address(hidden),lanes(("hidden",0)))
    if not aggregate:
        s.home(vid,s.token(vid))
    for inst in seq[:-1]:
        s.move(inst)
    result = s.regs.get("rax",())
    permitted = {(("hidden",0),8)} if hidden and not aggregate else set()
    insist(all(w in permitted for w in s.writes),"InvalidReturn","no extra memory publication on return",field)
    if hidden:
        insist(result==lanes(("hidden",0)),"InvalidReturn","aggregate return leaves the hidden address in RAX",field)
    if aggregate:
        size = layout(typ,oir)[0]
        want = [(s.address(plan["values"][vid]["slot"]),("hidden",0),size)] if size else []
        insist(s.copies==want,"InvalidReturn","publish entire returned aggregate",field)
    elif hidden:
        insist(s.memory(("hidden",0),8)==s.token(vid),"InvalidReturn","publish out8 bytes to hidden area",field)
    else:
        data = s.token(vid)
        insist(result==data+(0,)*(8-len(data)),"InvalidReturn","zero-extended scalar in RAX",field,vid)


def check_machine(fn, sf, oir):
    plan = fn["plan"]
    field = "/functions/"+"/".join(sf["id"])+"/blocks"
    blocks = fn["blocks"]
    prologues = [b for b in blocks if b["role"]=="prologue"]
    exits = [b for b in blocks if b["role"]=="epilogue"]
    insist(len(prologues)==len(exits)==1 and blocks[0] is prologues[0],"InvalidFrame","unique physical entry and epilogue",field)
    entry, end = prologues[0], exits[0]
    machine_entry(entry,sf,oir,plan,field+"/"+entry["id"])
    machine_exit(end,plan,field+"/"+end["id"])
    entry_targets = [b["label"] for b in blocks if b["role"]=="source" and b["sourceBlock"]==sf["entry"]]
    insist(len(entry_targets)==1 and entry["instructions"][-1]["mnemonic"]=="jmp" and
           entry["instructions"][-1]["operands"]==entry_targets,"InvalidCFG","prologue transfers to OIR entry",field)

    locations = sorted((-s["offset"],-s["offset"]+s["size"],s["kind"]) for s in plan["slots"].values())
    starts = [lo for lo,hi,k in locations]
    sources = {v["id"]:v for b in sf["blocks"] for v in [*b["operations"],b["terminator"]]}
    targets = {tuple(f["id"]):f for f in oir["functions"]}
    by_node = defaultdict(list)
    stack_params = {a["offset"] for a in plan["abi"]["arguments"] if a["kind"]=="stack"}
    for b in blocks:
        last_flags = None
        for inst in b["instructions"]:
            code = inst["mnemonic"]
            ops = [operand(t) for t in inst["operands"]]
            node = inst["origin"]["oirNode"]
            at = field+"/"+b["id"]+"/"+inst["id"]
            if node:
                by_node[node].append(inst)
            if b is not entry and b is not end:
                first = ops[0] if ops else {}
                mutates = code not in ("jmp","call","test","cmp") and not code.startswith("j")
                insist(code not in ("push","pop","ret") and not (mutates and first.get("name") in ("rsp","rbp")),
                       "InvalidFrame","fixed frame pointer and stack pointer throughout the body",at)
                if mutates and first.get("name") in COLORS:
                    insist(first["name"] in plan["saved"],"InvalidABI","all written callee-saved registers backed up",at)
                if code=="call":
                    insist(node in sources and sources[node]["opcode"]=="call","InvalidCall","machine call has an OIR call origin",at)
                if code=="jmp" and end["label"] in inst["operands"]:
                    insist(node in sources and sources[node]["opcode"] in ("result.propagate","return","return.unit"),
                           "InvalidReturn","only semantic returns enter epilogue",at)
            for index, op in enumerate(ops):
                if op.get("kind") != "mem":
                    continue
                base = op["base"]
                size = max(1,op["bits"]//8)
                offset = op.get("offset",0)
                if base == "rsp":
                    insist(node in sources and sources[node]["opcode"]=="call" and code=="mov" and index==0
                           and size==8 and 0<=offset and offset%8==0 and offset+size<=plan["outgoingBytes"],
                           "InvalidABI","outgoing stack argument within reserved area",at)
                if base != "rbp":
                    continue
                if offset >= 0:
                    insist(b is entry and offset in stack_params and index==1 and size<=8,
                           "InvalidStackSlot","only declared incoming arguments above the frame",at)
                else:
                    i=bisect_right(starts,offset)-1
                    insist(i>=0 and offset+size<=locations[i][1],"InvalidStackSlot","RBP-relative access fits one allocated slot",at)
                    if locations[i][2] in ("result-pointer","callee-save","incoming-pointer"):
                        reads = index>0 and code in ("mov","movzx")
                        protected = b is entry or reads and (locations[i][2]=="result-pointer" or b is end)
                        insist(protected,"InvalidStackSlot","private ABI slot is protected in the body",at)
            iscc = code.startswith("set") or code.startswith("j") and code!="jmp"
            if iscc:
                insist(last_flags is not None and last_flags[1]==node,
                       "InvalidFlags","conditional consumer has a live flag producer at the same semantic operation",at)
                cond = code[3:] if code.startswith("set") else code[1:]
                producer = last_flags[0]
                insist(producer in ("cmp","test","add","sub"),"InvalidFlags","defined predicate after unsigned arithmetic or compare",at)
                if cond in ("s","ns"):
                    insist(node in sources and sources[node]["opcode"]=="port.write" and producer=="test",
                           "InvalidFlags","signed error test is restricted to Linux write return",at)
            if code in ("cmp","test","add","sub","imul","xor","and","or","shl","shr"):
                last_flags = (code,node)
            if code in ("call","syscall"):
                last_flags = None
    for nid, n in sources.items():
        if n["opcode"]=="call":
            check_call(by_node[nid],n,sf,targets[tuple(n["callee"])],oir,plan,field+"/"+nid)
        elif n["opcode"] in ("return","return.unit"):
            seq = by_node[nid]
            insist(seq and seq[-1]["mnemonic"]=="jmp" and seq[-1]["operands"]==[end["label"]],
                   "InvalidReturn","return block reaches shared restoring epilogue",field+"/"+nid)
            return_value(seq,n,sf,oir,plan,field+"/"+nid)
