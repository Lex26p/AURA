"""Independent machine contracts for checked operations, branch arms and port outcomes.

These checks derive the expected flags, condition, widths, payload channels and
destinations from the OIR opcode and the W0 catalog. They consume the *submitted*
instruction groups and follow its machine successors; the selection pass isn't used.
"""
from w1.wire import FORMS
from w3.wire import Problem
from .isa import REG
from .layout import indirect, layout


def subreg(name, bits):
    return next(k for k, pair in REG.items() if pair == (name, bits))


def ind(base, offset=0):
    return "[" + base + (format(offset, "+d") if offset else "") + "]"


def memory(bits, base, offset=0):
    word = {8: "BYTE", 16: "WORD", 32: "DWORD", 64: "QWORD"}[bits]
    return word + " PTR " + ind(base, offset)


def ins(op, *args):
    return (op, *args)


class Contracts:
    def __init__(self, emitted, source, package):
        self.package = package
        self.function = source
        self.plan = emitted["plan"]
        self.blocks = {b["id"]: b for b in emitted["blocks"]}
        self.values = {v["id"]: v["type"] for v in source["values"]}
        self.edge_info = {e["id"]: e for e in source["edges"]}
        self.edge_blocks = {b["edge"]: b for b in emitted["blocks"] if b["role"] == "edge"}
        self.exit = next(b for b in emitted["blocks"] if b["role"] == "epilogue")
        self.anchors = {a["oirNode"]: b for b in emitted["blocks"] for a in b["anchors"]}
        self.groups = {}
        for b in emitted["blocks"]:
            if b["role"] == "edge":
                continue  # parallel transfer has a separate verification contract
            for i in b["instructions"]:
                nid = i["origin"]["oirNode"]
                self.groups.setdefault(nid, {}).setdefault(b["id"], []).append(ins(i["mnemonic"], *i["operands"]))

    def fail(self, rule, expected=None, actual=None):
        raise Problem(self.code, rule, "/functions/" + "/".join(self.function["id"]) +
                      "/nodes/" + self.node["id"], expected, actual)

    def expect(self, b, seq):
        got = self.parts.pop(b["id"], [])
        if seq != got:
            i = next((k for k,(x,y) in enumerate(zip(seq,got)) if x != y), min(len(seq),len(got)))
            self.fail("instruction does not establish the OIR contract at group index " + str(i),
                      seq[i] if i < len(seq) else "end", got[i] if i < len(got) else "end")

    def offset(self, slot):
        return -self.plan["slots"][slot]["offset"]

    def bits(self, vid):
        return 8 * layout(self.values[vid], self.package)[0]

    def load(self, vid, target="rax"):
        home = self.plan["values"][vid]
        if self.values[vid] == "Unit":
            s = subreg(target, 32)
            return [ins("xor", s, s)]
        bits = self.bits(vid)
        canonical_width = 64 if bits == 64 else 32
        dst = subreg(target, canonical_width)
        if home["kind"] == "literal":
            return [ins("mov", dst, str(int(next(iter(home["value"].values())))))]
        if home["kind"] == "reg":
            return [ins("mov", dst, subreg(home["reg"], canonical_width))]
        return [ins("movzx" if bits < 32 else "mov", dst,
                    memory(bits, "rbp", self.offset(home["slot"])))]

    def save(self, vid, src="rax"):
        if self.values[vid] == "Unit":
            return []
        home = self.plan["values"][vid]
        bits = self.bits(vid)
        if home["kind"] == "reg":
            bits = max(bits, 32)
            dest = subreg(home["reg"], bits)
        else:
            dest = memory(bits, "rbp", self.offset(home["slot"]))
        return [ins("mov", dest, subreg(src, bits))]

    def address_of(self, vid, regname):
        t = self.values[vid]
        if isinstance(t,dict) and ("ref" in t or "place" in t):
            return self.load(vid, regname)
        slot = self.plan["values"][vid]["slot"]
        return [ins("lea", regname, ind("rbp", self.offset(slot)))]

    def target(self, b, index, role=None):
        if len(b["successors"]) <= index:
            self.fail("missing machine continuation", role, b["id"])
        item = self.blocks[b["successors"][index]]
        if role and item["role"] != role:
            self.fail("incorrect destination of machine predicate", role, item["role"])
        return item

    def split(self, b, seq, cc, taken_role, other_role):
        yes = self.target(b, 0, taken_role)
        no = self.target(b, 1, other_role)
        if yes["id"] == no["id"] or len(b["successors"]) != 2:
            self.fail("checked predicate requires two distinct machine arms")
        self.expect(b, seq + [ins("j"+cc, yes["label"]), ins("jmp", no["label"])])
        return yes, no

    def go(self, b, seq, dest=None):
        next_b = self.target(b, 0)
        if len(b["successors"]) != 1 or (dest and dest["id"] != next_b["id"]):
            self.fail("incorrect machine jump", dest["id"] if dest else 1, b["successors"])
        self.expect(b, seq + [ins("jmp", next_b["label"])])
        return next_b

    def numeric(self):
        n, operands, at = self.node, self.inputs, self.first
        op, output = n["opcode"], n["result"]
        width, action, *_ = op.split(".")
        prefix = self.load(operands[0])
        if len(operands) == 2:
            prefix += self.load(operands[1], "r10")
        cc = {"eq":"e", "ne":"ne", "lt":"b", "le":"be", "gt":"a", "ge":"ae"}
        if action in cc:
            self.expect(at, prefix + [ins("cmp","eax","r10d"),ins("set"+cc[action],"al"),
                                     ins("movzx","eax","al")] + self.save(output))
            return
        if action == "widen":
            self.expect(at, prefix + self.save(output))
            return
        if action == "convert":
            seq, test = [ins("cmp","eax","255")], "a"
        elif action == "mul":
            seq = [ins("imul","rax","r10")]
            if width == "u8":
                seq.append(ins("cmp","rax","255"))
            else:
                seq += [ins("mov","r11d","4294967295"),ins("cmp","rax","r11")]
            test = "a"
        elif action == "add" and width == "u8":
            seq,test = [ins("add","eax","r10d"),ins("cmp","eax","255")],"a"
        else:
            seq,test = [ins(action,"eax","r10d")],"b"
        error, success = self.split(at,prefix+seq,test,"checked-error","checked-ok")
        form = FORMS[n["type"]["result"]]
        ok = [] if form["codec"] == "eax.u8-overflow/1" else [ins("shl","rax","32")]
        continuation = self.go(success, ok + self.save(output))
        err = form["err"][n["errors"][0]]
        self.go(error, [ins("mov","eax",str(err))] + self.save(output), continuation)

    def edge(self, arm):
        return self.edge_blocks[self.arms[arm]["id"]]

    def dispatch(self, start, prefix, cases):
        """Check every tag-to-destination action, including the final exhaustive arm."""
        b = start
        for code, target in cases[:-1]:
            matched, b = self.split(b,prefix+[ins("cmp","eax",str(code))],"e",target["role"],"next-case")
            if matched["id"] != target["id"]:
                self.fail("tag went to another case",target["id"],matched["id"])
            prefix = []
        self.go(b,prefix,cases[-1][1])

    def result(self):
        n = self.node
        result = n["result"]
        op = n["opcode"]
        if op in ("result.ok","result.err"):
            form = FORMS[n["type"]["result"]]
            if op == "result.err":
                spec = [ins("mov","eax",str(form["err"][n["args"][1]]))]
            else:
                spec = self.load(self.inputs[0])
                if form["codec"] == "out8/1":
                    spec.append(ins("shl","rax","32"))
            self.expect(self.first, spec + self.save(result))
            return
        inp = self.inputs[0]
        form = FORMS[self.values[inp]["result"]]
        spec = self.load(inp)
        if form["codec"] == "out8/1":
            chk, cc, payload = ins("test","eax","eax"), "e", [ins("shr","rax","32")]
        else:
            chk, cc, payload = ins("cmp","eax","256"), "b", []
        good, bad = self.split(self.first, spec+[chk], cc, "result-ok", "result-error")
        self.go(good, payload+self.save(self.arms["Ok"]["arguments"][0]), self.edge("Ok"))
        if op == "matchResult":
            self.dispatch(bad, [], [(form["err"][e],self.edge(e)) for e in form["errors"]])
            return
        destinations = [b for b in self.blocks.values() if b["role"]=="propagate-error" and b["id"] in self.parts]
        if len(destinations) != len(form["errors"]):
            self.fail("all propagated error outcomes must have distinct witnesses")
        # Interpret branch destinations directly and verify each return mapping.
        b = bad
        mappings = {m["from"]:m["to"] for m in n["args"][2]}
        result_form = FORMS[self.function["signature"]["result"]["result"]]
        for i, error in enumerate(form["errors"]):
            if i < len(form["errors"])-1:
                dest, b = self.split(b,[ins("cmp","eax",str(form["err"][error]))],"e","propagate-error","next-case")
            else:
                dest = self.go(b,[])
            encoded = result_form["err"][mappings[error]]
            seq = [ins("mov","eax",str(encoded))]
            if result_form["codec"] == "out8/1":
                seq += [ins("mov","r10",memory(64,"rbp",self.offset(self.plan["hiddenResult"]))),
                        ins("mov",memory(64,"r10"),"rax"),ins("mov","rax","r10")]
            self.go(dest, seq, self.exit)

    def port(self):
        n, arg = self.node, self.inputs[0]
        is_lab = n["opcode"] == "port.emit034"
        t = self.values[arg]
        if is_lab:
            offset = self.offset(self.plan["ioTemp"])
            seq = self.load(arg) + [ins("mov",memory(16,"rbp",offset),"ax"),ins("lea","rsi",ind("rbp",offset))]
            count = 2
        else:
            seq = self.address_of(arg,"rsi")
            count = (t.get("place",t.get("to",t)))["array"]
        seq += [ins("mov","edi","1"),ins("mov","edx",str(count)),ins("mov","eax","1"),ins("syscall"),
                ins("mov","r10d",str(count)),ins("cmp","rax","r10")]
        good, partial = self.split(self.first,seq,"e","port-complete","port-incomplete")
        ok = [] if is_lab else [ins("shl","rax","32")] + self.save(n["result"])
        join = self.go(good,ok)
        if is_lab:
            self.expect(partial,[ins("mov","edi","74"),ins("mov","eax","60"),ins("syscall")])
            if partial["successors"]:
                self.fail("hard port error must end the observed execution")
        else:
            bad, short = self.split(partial,[ins("test","rax","rax")],"s","port-error","port-short")
            for b, name in ((bad,"WriteFailure"),(short,"ShortWrite")):
                code = FORMS[n["type"]["result"]]["err"][name]
                self.go(b,[ins("mov","eax",str(code))] + self.save(n["result"]),join)

    def aggregate(self, typ):
        if not isinstance(typ,dict):
            return False
        if "array" in typ:
            return True
        if "nominal" in typ:
            key = typ["nominal"]
            full = [key["project"],key["module"],key["def"]]
            return next(x["kind"] for x in self.package["types"] if x["key"]==full) == "record"
        return False

    def array(self):
        vid, index = self.inputs[:2]
        t = self.values[vid]
        array = t.get("place",t.get("to",t))
        size = layout(array["element"],self.package)[0]
        seq = self.load(index,"r10")+[ins("cmp","r10d",str(array["array"]))]
        within, bounds = self.split(self.first,seq,"b","in-bounds","edge")
        if bounds["id"] != self.edge("Bounds")["id"]:
            self.fail("bounds failure must transfer directly without a memory access")
        seq = self.address_of(vid,"r11") + [ins("mov","eax",str(size)),ins("imul","r10","rax"),ins("add","r10","r11")]
        if self.node["opcode"] == "array.read":
            out = self.arms["Ok"]["arguments"][0]
            if self.aggregate(array["element"]):
                offset = self.offset(self.plan["values"][out]["slot"])
                seq += [ins("mov","rsi","r10"),ins("lea","rdi",ind("rbp",offset))]
                if size:
                    seq += [ins("mov","ecx",str(size)),ins("rep movsb")]
            elif size:
                seq += [ins("movzx" if size<4 else "mov", "rax" if size==8 else "eax",
                            memory(size*8,"r10"))] + self.save(out)
        else:
            val = self.inputs[2]
            if self.aggregate(array["element"]):
                offset = self.offset(self.plan["values"][val]["slot"])
                seq += [ins("lea","rsi",ind("rbp",offset)),ins("lea","rdi",ind("r10"))]
                if size:
                    seq += [ins("mov","ecx",str(size)),ins("rep movsb")]
            elif size:
                seq += self.load(val)+[ins("mov",memory(size*8,"r10"),subreg("rax",size*8))]
        self.go(within,seq,self.edge("Ok"))

    def check(self):
        for block in self.function["blocks"]:
            self.arms = {self.edge_info[e]["arm"]:self.edge_info[e] for e in block["outgoing"]}
            for n in [*block["operations"],block["terminator"]]:
                self.node, self.inputs = n, [v["value"] for v in n["operands"]]
                self.first = self.anchors[n["id"]]
                self.parts = dict(self.groups.get(n["id"],{}))
                op = n["opcode"]
                if op.startswith(("u8.","u32.")):
                    self.code = "NumericLowering"
                    self.numeric()
                elif op.startswith("result.") or op=="matchResult":
                    self.code = "InvalidResultCodec"
                    self.result()
                elif op.startswith("port."):
                    self.code = "InvalidExternalEffect"
                    self.port()
                elif op in ("array.read","array.write"):
                    self.code = "InvalidMemoryDependency"
                    self.array()
                elif op == "condbr":
                    self.code = "InvalidControlFlow"
                    t,f = self.split(self.first,self.load(self.inputs[0])+[ins("test","eax","eax")],"ne","edge","edge")
                    if t["id"]!=self.edge("true")["id"] or f["id"]!=self.edge("false")["id"]:
                        self.fail("branch must select the corresponding source arm")
                elif op == "enum.match":
                    self.code = "InvalidControlFlow"
                    arg = self.inputs[0]
                    enum=self.values[arg]["nominal"]
                    key=[enum["project"],enum["module"],enum["def"]]
                    variants=next(d["variants"] for d in self.package["types"] if d["key"]==key)
                    self.dispatch(self.first,self.load(arg),[(i,self.edge(tag)) for i,tag in enumerate(variants)])
                elif op == "br":
                    self.code = "InvalidControlFlow"
                    self.go(self.first,[],self.edge("jump"))
                else:
                    continue
                if self.parts:
                    self.fail("unexpected instructions attributed to this semantic operation",actual=sorted(self.parts))


def check_operations(fn, sf, oir):
    Contracts(fn,sf,oir).check()

