"""Bounded differential probes. Each walker reads its own representation and graph.

Known primitive observations are shared; the sealed arithmetic oracles and explicit
expected traces in accept.py give an independent check on those primitive meanings.
"""
import copy
import operator
from collections import defaultdict
from w1.wire import OPS

MISSING = object()
COMPARISONS = {"lt":operator.lt, "le":operator.le, "gt":operator.gt,
               "ge":operator.ge, "eq":operator.eq, "ne":operator.ne}


def primitive_number(op, args):
    bits, action, *suffix = op.split(".")
    cap = 255 if bits=="u8" else (1 << 32)-1
    x = args[0]
    if action in COMPARISONS:
        return COMPARISONS[action](*args)
    if action=="widen":
        return x
    if action=="convert":
        return {"ok": x} if x<=255 else {"err":"OutOfRange"}
    f = {"mul":operator.mul, "add":operator.add, "sub":operator.sub}[action]
    result = f(*args)
    if result < 0:
        return {"err":"Underflow"}
    if result > cap:
        return {"err":"Overflow"}
    return {"ok":result}


class Halt(Exception):
    pass


class Probe:
    def __init__(self, image, name, memory, responses):
        self.functions = {tuple(f["id"]): f for f in image["functions"]}
        self.main = next(k for k in self.functions if k[-1]==name)
        self.memory = copy.deepcopy(memory)
        self.responses = iter(responses)
        self.events = []
        self.errors = []
        self.steps = 0

    def observe(self, invoke, arguments):
        try:
            result = invoke(self.main,arguments)
            end = {"return":result}
        except Halt:
            end = {"halt":74}
        return {"termination":end, "events":self.events, "errors":self.errors, "memory":self.memory}

    def work(self):
        self.steps += 1
        if self.steps>4096:
            raise ValueError("observation path exceeds probe step budget")

    def action(self, code, operands, args, source_node, at, callee, invoke):
        if code.startswith(("u8.","u32.")):
            value = primitive_number(code,operands)
        elif code in ("copy","move"):
            value = operands[0]
            if code=="move":
                self.events.append(["move",source_node])
        elif code=="stack.place":
            value = ".".join(at+(source_node,))
        elif code=="record.field":
            value = operands[0]+"."+args[1]
        elif code in ("borrow.read","borrow.write","borrow.end"):
            self.events.append([code,operands[0]])
            value = None if code=="borrow.end" else operands[0]
        elif code=="ref.load":
            value = copy.deepcopy(self.memory[operands[0]])
            self.events.append(["read",operands[0],value])
        elif code=="ref.store":
            self.memory[operands[0]] = copy.deepcopy(operands[1])
            self.events.append(["write",*copy.deepcopy(operands)])
            value = None
        elif code=="array.make":
            value = list(operands)
        elif code=="call":
            value = invoke(tuple(callee),operands)
        elif code=="result.ok":
            value = {"ok":operands[0]}
        elif code=="result.err":
            value = {"err":args[1]}
        elif code in ("port.write","port.emit034"):
            if code=="port.write":
                request = operands[0]
            else:
                codeword = operands[0].get("ok",256)
                request = [codeword%256,codeword//256]
            count = next(self.responses,len(request))
            actual = request[:max(count,0)]
            self.events.append(["external",source_node,request,actual,count])
            if code=="port.emit034" and count!=len(request):
                raise Halt
            if code=="port.emit034":
                value = None
            elif count<0:
                value = {"err":"WriteFailure"}
            elif count<len(request):
                value = {"err":"ShortWrite"}
            else:
                value = {"ok":len(request)}
        else:
            raise AssertionError("operation outside selected observation probes: "+code)
        if code!="call" and isinstance(value,dict) and "err" in value:
            self.errors.append([source_node,code,value["err"]])
        return value

    def route(self, code, values, args, source_node):
        if code=="br":
            return "jump", MISSING
        if code=="condbr":
            return ("true" if values[0] else "false"), MISSING
        if code=="enum.match":
            return values[0], MISSING
        if code in ("result.propagate","matchResult"):
            v = values[0]
            if "ok" in v:
                return "Ok",v["ok"]
            if code=="matchResult":
                return v["err"], MISSING
            mapped = next(e["to"] for e in args[2] if e["from"]==v["err"])
            return None,{"err":mapped}
        if code in ("array.write","array.read"):
            pointer,index = values[:2]
            array=self.memory[pointer]
            if not 0<=index<len(array):
                self.errors.append([source_node,code,"Bounds"])
                return "Bounds",MISSING
            if code=="array.write":
                array[index]=values[2]
                self.events.append(["write-element",pointer,index,values[2]])
                return "Ok",MISSING
            self.events.append(["read-element",pointer,index,array[index]])
            return "Ok",array[index]
        if code=="return":
            return None,values[0]
        if code=="return.unit":
            return None,None
        raise AssertionError("unexpected terminator "+code)


def sir_run(image, name, arguments, memory=None, responses=()):
    probe=Probe(image,name,memory or {},responses)
    def invoke(key, inputs):
        fun=probe.functions[key]
        parameters=dict(zip((p["id"] for p in fun["signature"]["parameters"]),inputs,strict=True))
        table={b["id"]:b for b in fun["blocks"]}
        block=fun["entry"]
        block_args={}
        temporaries={}

        def resolve(ref):
            if "block" in ref: return block_args[(ref["block"],ref["param"])]
            if "param" in ref: return parameters[ref["param"]]
            if "node" in ref: return temporaries[ref["node"]]
            assert len(ref)==1
            return next(iter(ref.values()))

        while True:
            probe.work()
            b=table[block]
            for node in [*b["operations"],b["terminator"]]:
                op,args=node["op"],node["args"]
                values=[]
                for role,arg in zip(OPS[op]["wire"],args,strict=True):
                    if role=="v": values.append(resolve(arg))
                    elif role=="values": values.extend(resolve(v) for v in arg)
                    elif role=="fields": values.extend(resolve(v["value"]) for v in arg)
                if node is not b["terminator"]:
                    temporaries[node["id"]]=probe.action(op,values,args,node["id"],key,node["callee"],invoke)
                    continue
                arm,payload=probe.route(op,values,args,node["id"])
                if arm is None: return payload
                if op=="br": edge=args[0]
                elif op=="condbr": edge=args[1 if arm=="true" else 2]
                elif op=="result.propagate": edge=args[1]
                elif op in ("array.read","array.write"): edge=args[-2 if arm=="Ok" else -1]
                else: edge=next(c["edge"] for c in args[1] if c["tag"]==arm)
                target=edge["target"]
                passing=([payload] if payload is not MISSING else [])+[resolve(v) for v in edge["args"]]
                block_args.update({(target,p["id"]):v for p,v in zip(table[target]["parameters"],passing,strict=True)})
                block=target
    return probe.observe(invoke,arguments)


def oir_run(image, name, arguments, memory=None, responses=()):
    probe=Probe(image,name,memory or {},responses)
    def invoke(key,inputs):
        f=probe.functions[key]
        params=dict(zip((p["id"] for p in f["signature"]["parameters"]),inputs,strict=True))
        values={}
        for v in f["values"]:
            d=v["definition"]
            if d["kind"]=="parameter": values[v["id"]]=params[d["name"]]
            if d["kind"]=="literal": values[v["id"]]=next(iter(d["literal"].values()))
        definitions={v["id"]:v["definition"] for v in f["values"]}
        table={b["id"]:b for b in f["blocks"]}
        arms={(e["from"],e["arm"]):e for e in f["edges"]}
        current=f["entry"]
        while True:
            probe.work()
            b=table[current]
            for n in b["operations"]:
                vals=[values[o["value"]] for o in n["operands"]]
                result=probe.action(n["opcode"],vals,n["args"],n["origin"]["node"],key,n["callee"],invoke)
                if n["result"] is not None: values[n["result"]]=result
            t=b["terminator"]
            arg_values=[values[o["value"]] for o in t["operands"]]
            arm,payload=probe.route(t["opcode"],arg_values,t["args"],t["origin"]["node"])
            if arm is None: return payload
            e=arms[(current,arm)]
            actual=[]
            for vid in e["arguments"]:
                d=definitions[vid]
                if d["kind"]=="payload":
                    assert d["edge"]==e["id"] and payload is not MISSING
                    actual.append(payload)
                else:
                    actual.append(values[vid])
            current=e["to"]
            values.update(zip(table[current]["parameters"],actual,strict=True))
    return probe.observe(invoke,arguments)
