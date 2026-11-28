"""Control-flow and dominance of source values. No execution or graph rewriting."""
from collections import deque

from w1.wire import Failure, OPS


def edges(terminator):
    for role,arg in zip(OPS[terminator["op"]]["wire"],terminator["args"],strict=True):
        if role=="edge":
            yield arg
        elif role=="cases":
            yield from (case["edge"] for case in arg)


def references(node):
    """Only value positions, never IDs embedded in nominal type/target metadata."""
    for role,arg in zip(OPS[node["op"]]["wire"],node["args"],strict=True):
        if role=="v":
            yield arg
        elif role=="values":
            yield from arg
        elif role=="fields":
            yield from (pair["value"] for pair in arg)
        elif role=="edge":
            yield from arg["args"]
        elif role=="cases":
            for case in arg:
                yield from case["edge"]["args"]


def positions(block):
    yield from block["operations"]
    yield block["terminator"]


def analyze(body, ctx, *, budget):
    blocks={b["id"]:b for b in body["blocks"]}
    entry=body["entry"]
    if blocks[entry]["parameters"]:
        raise Failure("InvalidControlFlow","type",ctx.at("entry"),"entry has no incoming edge arguments")
    succ={k:sorted({e["target"] for e in edges(b["terminator"])}) for k,b in blocks.items()}
    pred={k:[] for k in blocks}
    for k in sorted(blocks):
        for dest in succ[k]: pred[dest].append(k)

    def spend(amount=1):
        nonlocal budget
        budget-=amount
        if budget<0:
            raise Failure("ResourceLimit","type",ctx,"bounded control-flow analysis")

    # Iterative DFS postorder over the reachable CFG.
    order=[]
    seen={entry}
    stack=[(entry,iter(succ[entry]))]
    while stack:
        spend()
        current,kids=stack[-1]
        child=next(kids,None)
        if child is None:
            order.append(current); stack.pop()
        elif child not in seen:
            seen.add(child); stack.append((child,iter(succ[child])))
    order.reverse()
    rank={k:i for i,k in enumerate(order)}
    # Cooper-Harvey-Kennedy immediate dominators (linear storage).
    parent={entry:entry}
    changed=True
    while changed:
        changed=False
        for k in order[1:]:
            incoming=(p for p in pred[k] if p in parent)
            ancestor=next(incoming)
            for other in incoming:
                while other!=ancestor:
                    spend()
                    if rank[other]>rank[ancestor]: other=parent[other]
                    else: ancestor=parent[ancestor]
            spend()
            if parent.get(k)!=ancestor:
                parent[k]=ancestor; changed=True
    children={k:[] for k in order}
    for k,p in parent.items():
        if k!=entry: children[p].append(k)
    start={}; stop={}; clock=0
    visits=[(entry,False)]
    while visits:
        k,finished=visits.pop()
        if finished: stop[k]=clock
        else:
            start[k]=clock; clock+=1
            visits.append((k,True))
            visits.extend((c,False) for c in children[k])
    origin={n["id"]:(b["id"],i) for b in blocks.values() for i,n in enumerate(positions(b))}
    for k,b in blocks.items():
        for i,n in enumerate(positions(b)):
            spend()
            for arg in references(n):
                if "node" in arg: owner,pos=origin[arg["node"]]
                elif "block" in arg: owner,pos=arg["block"],-1
                else: continue
                if owner==k:
                    good=pos<i
                elif k in seen:
                    good=owner in seen and start[owner]<=start[k]<stop[owner]
                else:
                    # No entry-to-use execution path. All IDs and types are checked.
                    good=True
                if not good:
                    raise Failure("InvalidControlFlow","type",ctx.at("blocks",k,node=n["id"]),
                                  "definition must dominate its use, including edge arguments",arg,n["id"])
    return {"entry":entry,"reachable":sorted(seen),"unreachable":sorted(set(blocks)-seen),
            "successors":succ,"predecessors":pred,"immediateDominator":{k:(None if k==entry else p) for k,p in parent.items()},
            "reversePostorder":order}
