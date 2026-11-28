"""Independent checks on the submitted memory proof graph, without executing a transfer."""
import hashlib

from w1.wire import Failure
from .artifact import bytes_of
from .flow import positions


def check_memory(function,ctx):
    memory=function["memory"]
    states=memory["states"]
    blocks=memory["blocks"]
    body={b["id"]:b for b in function["blocks"]}

    def insist(ok,rule,at=ctx):
        if not ok:
            raise Failure("InvalidSIR","validation",at,rule)

    for token,view in states.items():
        expected="sha256:"+hashlib.sha256(b"aura:memory-state:1\0"+bytes_of(view)).hexdigest()
        insist(token==expected,"abstract memory state content address")
        active={}
        for loan in view["loans"]:
            name=loan["id"]; right=loan["right"]; chain=right["via"]
            insist(name not in active and chain and chain[-1]==name,"each live loan has one acquisition")
            for parent in chain[:-1]:
                insist(parent in active,"parent loan must be live when a child exists")
            active[name]=right
        for right in list(view["rights"].values())+[s["right"] for s in view["storedRefs"]]:
            if "invalid" not in right:
                insist(all(loan in active for loan in right["via"]),"live handle must have live ancestors")
    entry=function["entry"]
    insist(entry in blocks,"memory proof has entry state")
    incoming={k:set() for k in blocks}
    for bid,b in body.items():
        if bid not in blocks:
            insist(all(n["memory"] is None for n in positions(b)),"infeasible block has no executed transfer")
            continue
        block=blocks[bid]
        previous=set(block["in"])
        insist(bool(previous),"feasible block has at least one incoming state")
        for n in positions(b):
            point=n["memory"]
            loc=ctx.at("blocks",bid,node=n["id"])
            insist(point is not None,"feasible operation has memory evidence",loc)
            before=set(point["before"]); after=set(point["after"])
            insist(before==previous and bool(after),"consecutive program points compose",loc)
            insist(before<=states.keys() and after<=states.keys(),"memory certificate references existing states",loc)
            previous=after
        insist(previous==set(block["out"]),"terminator poststates equal block exit states")
        term=b["terminator"]["memory"]
        outgoing=term.get("edges",[])
        if outgoing:
            insist({e["state"] for e in outgoing}==previous,"all successor states have an edge")
        for edge in outgoing:
            target=edge["target"]
            insist(target in blocks and target in function["flow"]["successors"][bid],"feasible edge is in source CFG")
            incoming[target].add(edge["state"])
    for bid,values in incoming.items():
        supplied=set(blocks[bid]["in"])
        insist(values<=supplied if bid==entry else values==supplied,
               "every feasible predecessor contributes exactly its outgoing state to the fixed point")
