"""Operational assertions and counterexamples independent of the production builder."""
import copy
import hashlib
import json
from collections import Counter
from pathlib import Path

from observations import sir_run, oir_run

ROOT = Path(__file__).resolve().parents[2]


def eq(got, expected, rule):
    if got!=expected or type(got) is not type(expected):
        raise AssertionError(f"{rule}: expected {expected!r}, got {got!r}")


def function(oir, name="run"):
    return next(f for f in oir["functions"] if f["id"][-1]==name)


def points(fn):
    return {n["origin"]["node"]:n for b in fn["blocks"] for n in [*b["operations"],b["terminator"]]}


def graph_check(model, label):
    f=function(model)
    blocks={b["id"]:b for b in f["blocks"]}
    if label=="diamond":
        incoming=[(e["from"],e["arguments"]) for e in f["edges"] if e["to"]=="blend"]
        eq(sorted(incoming),[("fire",["v:takefire"]),("ice",["v:takeice"])],"branch merge values")
        eq(blocks["blend"]["parameters"],["arg:blend:picked"],"merge defines one parameter")
        eq(f["cfg"]["immediateDominator"]["blend"],"begin","diamond merge dominance")
        return incoming
    if label=="counter":
        back=next(e for e in f["edges"] if e["backedge"])
        eq((back["from"],back["to"],back["arguments"]),("next","test",["arg:next:updated"]),"loop-carried SSA input")
        eq(len(blocks["test"]["incoming"]),2,"initial and loop incoming")
        eq(next(e for e in f["edges"] if e["arm"]=="Ok")["arguments"][0].startswith("payload:"),True,"success value")
        return back
    if label=="exits":
        eq(f["cfg"]["unreachable"],["orphan"],"unreachable preserved")
        terms=[b for b in f["blocks"] if b["terminator"]["opcode"]=="return"]
        eq(len(terms),3,"two live and one unreachable exit")
        eq(points(f)["unused"]["memory"],None,"unreachable contributes no transfer")
        return {b["id"]:b["terminator"]["id"] for b in terms}
    if label=="parallel-edges":
        incoming=[(e["arm"],e["to"],e["arguments"]) for e in f["edges"]]
        eq(sorted(incoming),[("false","selected",["lit:u8:7"]),("true","selected",["lit:u8:13"])],"parallel edge identity")
        return incoming
    if label=="held-out":
        eq(len(blocks["commit"]["incoming"]),3,"three-way block-argument merge")
        return blocks["commit"]["incoming"]


def memory_checks(model, name):
    f=function(model)
    nodes=points(f)
    if name=="history":
        before,again,change,latest=[nodes[k] for k in ("first","again","change","latest")]
        eq(all(v["id"] not in {e["from"] for e in other["dependencies"]["memory"]} for v,other in [(before,again),(again,before)]),
           True,"two reads have no direct memory barrier")
        sets=[[e["from"] for e in x["dependencies"]["memory"]] for x in (change,latest)]
        eq({"op:first","op:again"}<=set(sets[0]),True,"writes ordered after earlier reads")
        eq(any(e["from"]=="op:change" and e["kind"]=="reaching-write" for e in latest["dependencies"]["memory"]),
           True,"read depends on reaching writer")
        for key,kind in (("first","Read"),("again","Read"),("change","Write"),("latest","Read")):
            eq(nodes[key]["effects"],[{"kind":kind,"region":"outside"}],"foreign effect")
        return {k:nodes[k]["dependencies"]["memory"] for k in ("first","again","change","latest")}
    if name=="record":
        for source in ("view","close","transfer"):
            eq(nodes[source]["memory"] is not None,True,"borrow/move certificate present")
        eq(nodes["setHi"]["id"] in {e["from"] for e in nodes["setLo"]["dependencies"]["memory"]},False,"disjoint field writes")
        return {k:nodes[k]["accesses"] for k in ("setHi","setLo","view","close","transfer")}
    if name=="notifications":
        dep=nodes["publishB"]["dependencies"]["effect"]
        eq("op:publishA" in [e["from"] for e in dep],True,"external actions ordered")
        return dep
    if name=="independent":
        a,b=nodes["north"],nodes["south"]
        for group in ("memory","effect","error","publication"):
            eq(any(e["from"]==a["id"] for e in b["dependencies"][group]),False,"no false barrier between independent units")
        eq(a["result"] in b["dependencies"]["data"],False,"no data dependency")
        return {k:nodes[k]["dependencies"] for k in ("north","south")}
    if name=="relay":
        target=function(model,"run")["effects"]["total"]
        eq(target,[{"kind":"Read","region":"output"},{"kind":"Write","region":"output"}],"transitive region substitution")
        return target


def compare(sir,oir,args,expected=None,*,name="run",memory=None,responses=()):
    a=sir_run(sir,name,args,memory,responses)
    b=oir_run(oir,name,args,memory,responses)
    eq(b,a,"SIR and operational traces")
    if expected is not None: eq(b["termination"],expected,"independent expected termination")
    return b


def observe_examples(name,sir,oir):
    if name=="history":
        b=compare(sir,oir,["bank",19],{"return":False},memory={"bank":7})
        eq(b["memory"],{"bank":19},"committed store")
        eq(b["events"],[["read","bank",7],["read","bank",7],["write","bank",19],["read","bank",19]],"read/write sequence")
        return b
    if name=="loop-memory":
        rows = [compare(sir,oir,["meter",flag],{"return":61 if flag else 27},memory={"meter":27})
                for flag in (False,True)]
        eq(rows[0]["events"],[["read","meter",27]],"zero backedge")
        eq(rows[1]["events"],[["read","meter",27],["write","meter",61],["read","meter",61]],"loop-carried memory")
        f=function(oir)
        deps=points(f)["sample"]["dependencies"]["memory"]
        eq(any(e["from"]=="op:replace" and e["kind"]=="reaching-write" for e in deps),True,"reaching write across backedge")
        return {"executions":rows,"loopDependencies":deps}
    if name=="ports":
        rows=[]
        for response,termination,prefix in [((2,2),{"return":{"ok":2}},[0,1]),((1,1),{"halt":74},[0]),((-1,-1),{"halt":74},[])]:
            b=compare(sir,oir,[],termination,responses=response)
            eq(b["events"][-1][3],prefix,"laboratory two-byte prefix retained")
            rows.append(b)
        return rows
    if name=="notifications":
        rows=[]
        for counts in ((2,2), (1,2),(-1,0)):
            r=compare(sir,oir,[],{"return":5},responses=counts)
            requests=[v[2] for v in r["events"]]
            eq(requests,[[65,10],[66,10]],"two external requests despite constant return")
            eq([v[3] for v in r["events"]], [x[:max(0,n)] for x,n in zip(requests,counts)],"ordered byte prefixes")
            rows.append(r)
        return rows
    if name=="array":
        rows=[compare(sir,oir,[i],{"return":34 if i<3 else 55}) for i in [0,2,3,4294967295]]
        eq(rows[-1]["errors"],[["alter","array.write","Bounds"]],"Bounds prevents array access")
        eq(list(rows[-1]["memory"].values()),[[8,13,21]],"failed write leaves bytes intact")
        return rows
    if name=="record":
        r=compare(sir,oir,[],{"return":11})
        eq([e[0] for e in r["events"]],["write","write","borrow.read","read","borrow.end","move"],"rights and move trace")
        return r
    if name=="errors":
        vectors=[(0,{"err":"Underflow"}),(3,{"err":"Underflow"}),(4,{"ok":2}),(85,{"ok":245}),(86,{"err":"Overflow"}),(255,{"err":"Overflow"})]
        return [compare(sir,oir,[i],{"return":result}) for i,result in vectors]
    if name=="relay":
        r=compare(sir,oir,["shelf"],{"return":17},memory={"shelf":32})
        eq(r["events"],[["read","shelf",32],["write","shelf",17],["read","shelf",17]],"multi-module observable memory")
        return r
    cases={"counter":[([i],i) for i in (0,5,128,255)],
           "imports":[([127],False),([254],True)],"held-out":[(["alpha"],37),(["beta"],38),(["gamma"],39)],
           "exits":[([True],10),([False],901)],"diamond":[([True],71),([False],93)],
           "parallel-edges":[([True],13),([False],7)],"independent":[([2,1],False),([1,2],True)]}
    return [compare(sir,oir,x,{"return":y}) for x,y in cases[name]]


def reference_u8(sir,oir):
    table=json.loads((ROOT/"oracle/u8.json").read_bytes())
    eq([v["n"] for v in table],list(range(256)),"frozen oracle domain")
    observations=[]
    for row in table:
        n=row["n"]
        r=compare(sir,oir,[n],name="twiceMinusOne")
        observed=r["termination"]["return"].copy()
        if "err" in observed:
            eq(len(r["errors"]),1,"only first failure")
            observed["at"]=r["errors"][0][1].split(".")[1]
        eq(observed,row["expected"],"oracle for input "+str(n))
        observations.append(observed)
    return {"observations":observations,"vectors":len(observations)}


def reference_u32(sir,oir):
    table=json.loads((ROOT/"oracle/u32.json").read_bytes())
    rows=[]
    for row in table:
        result=compare(sir,oir,row["args"],{"return":row["expected"]},name="test."+row["op"])
        rows.append(dict(row,observed=result["termination"]))
    return rows


def fresh_hash(oir):
    fields={k:v for k,v in oir.items() if k!="oirHash"}
    raw=json.dumps(fields,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
    return "sha256:"+hashlib.sha256(b"aura:oir:1\0"+raw).hexdigest()


# Each omission is made after a successful build and the entire artifact is rehashed.
MUTATIONS={
    "coherent-operand-swap":("independent","LoweringMismatch"),
    "operand":("independent","InvalidSSA"),
    "type":("history","TypeMismatch"),
    "missing-terminator":("diamond","InvalidCFG"),
    "branch-target":("diamond","InvalidCFG"),
    "memory-edge":("history","InvalidMemoryDependency"),
    "read":("history","EffectMismatch"),
    "write":("history","EffectMismatch"),
    "error-edge":("errors","InvalidErrorDependency"),
    "external-effect":("notifications","InvalidEffectDependency"),
    "origin":("diamond","InvalidOrigin"),
    "source-hash":("history","SnapshotMismatch"),
    "revision":("diamond","SnapshotMismatch"),
    "invalid-merge":("counter","InvalidSSA"),
    "reaching-write":("history","InvalidMemoryDependency"),
    "snapshot-root":("diamond","SnapshotMismatch"),
    "ownership-state":("record","InvalidSIR"),
    "use-before-definition":("independent","InvalidSSA"),
    "non-dominating-definition":("diamond","InvalidSSA"),
    "dependent-order":("history","InvalidMemoryDependency"),
    "entire-port-operation":("notifications","InvalidSSA"),
    "publication-dependency":("notifications","InvalidPublicationDependency"),
}


def mutate(source,name):
    obj=copy.deepcopy(source)
    fn=function(obj)
    ns=points(fn)
    blocks={b["id"]:b for b in fn["blocks"]}
    def remove_dep(node,group,predicate):
        dep=node["dependencies"][group]
        ix=next(i for i,e in enumerate(dep) if predicate(e))
        return dep.pop(ix)

    if name=="coherent-operand-swap":
        target=ns["compare"]
        target["args"].reverse()
        target["operands"].reverse()
        target["dependencies"]["data"].reverse()
        for value in fn["values"]:
            for use in value["uses"]:
                if use.get("node")==target["id"]:
                    use["operand"]=1-use["operand"]
    elif name=="operand": ns["compare"]["operands"][1]["value"]=ns["north"]["result"]
    elif name=="type": ns["latest"]["type"]="Bool"
    elif name=="missing-terminator": blocks["fire"].pop("terminator")
    elif name=="branch-target": fn["edges"][0]["to"]="noSuchBlock"
    elif name=="memory-edge": remove_dep(ns["change"],"memory",lambda x:x["from"]=="op:first")
    elif name=="read": ns["first"]["effects"].clear()
    elif name=="write": ns["change"]["effects"].clear()
    elif name=="error-edge":
        remove_dep(next(n for n in ns.values() if n["dependencies"]["error"]),"error",lambda x:True)
    elif name=="external-effect": ns["publishA"]["effects"].clear()
    elif name=="origin": ns["wide"]["origin"]["node"]="someOtherSource"
    elif name=="source-hash": obj["sirHash"]="sha256:"+"1"*64
    elif name=="revision": obj["revision"]="sha256:"+"2"*64
    elif name=="snapshot-root": obj["root"]="sha256:"+"3"*64
    elif name=="invalid-merge": next(e for e in fn["edges"] if e["backedge"])["arguments"]=[]
    elif name=="reaching-write": remove_dep(ns["latest"],"memory",lambda x:x["kind"]=="reaching-write")
    elif name=="ownership-state": ns["view"]["memory"]["after"].clear()
    elif name=="use-before-definition": blocks["entry"]["operations"].reverse()
    elif name=="non-dominating-definition":
        edge=next(e for e in fn["edges"] if e["from"]=="ice")
        edge["arguments"][0]=ns["takefire"]["result"]
    elif name=="dependent-order":
        ordered=blocks["entry"]["operations"]
        i=ordered.index(ns["change"])
        ordered[i],ordered[i+1]=ordered[i+1],ordered[i]
    elif name=="entire-port-operation": blocks["entry"]["operations"].remove(ns["publishA"])
    elif name=="publication-dependency":
        remove_dep(next(n for n in ns.values() if n["dependencies"]["publication"]),"publication",lambda x:True)
    else:
        raise AssertionError(name)
    obj["oirHash"]=fresh_hash(obj)
    return obj
