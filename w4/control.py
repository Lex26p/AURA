"""Verify the machine CFG and project its anchored paths onto the original OIR CFG."""
from collections import Counter, defaultdict, deque
from w3.wire import Problem, same


def branch_targets(block):
    rows=block["instructions"]; label=block["id"]
    if not rows: raise Problem("InvalidTransition","machine block requires an explicit terminator",label)
    last=rows[-1]; op=last["mnemonic"]
    if op not in ("jmp","ret","syscall") or block["terminator"]!=op:
        raise Problem("InvalidTransition","registered machine terminator required",label,actual=op)
    for i,n in enumerate(rows[:-1]):
        k=n["mnemonic"]
        if k in ("ret","jmp") or (k.startswith("j") and (i!=len(rows)-2 or op!="jmp")):
            raise Problem("InvalidTransition","machine branch must terminate its block",n["id"])
    targets=[]
    if len(rows)>=2 and rows[-2]["mnemonic"].startswith("j"):
        targets.append(rows[-2]["operands"][0])
    if op=="jmp": targets.append(last["operands"][0])
    return targets


def attach_predecessors(blocks):
    incoming={b["id"]:[] for b in blocks}
    for b in blocks:
        for label in b["successors"]:
            incoming[label].append(b["id"])
    for b in blocks:
        b["predecessors"]=sorted(set(incoming[b["id"]]))


def structural(blocks):
    index={b["id"]:b for b in blocks}
    if len(index)!=len(blocks):raise Problem("InvalidTransition","duplicate machine block","/blocks")
    preds={bid:set() for bid in index}
    for b in blocks:
        actual=branch_targets(b)
        same(actual,b["successors"],"successors from encoded transfer directions",b["label"],"InvalidTransition")
        for label in actual:
            if label not in index:raise Problem("InvalidTransition","machine label outside function",b["id"],actual=label)
            preds[label].add(b["id"])
    for b in blocks:
        same(b["predecessors"],sorted(preds[b["id"]]),"machine predecessors",b["id"],"InvalidTransition")


SUBDIVISIONS = frozenset((
    "checked-ok", "checked-error", "continuation", "in-bounds", "next-case",
    "result-ok", "result-error", "propagate-error", "port-complete",
    "port-incomplete", "port-error", "port-short",
))


def check_paths(fn,sf,budget):
    index={b["id"]:b for b in fn["blocks"]}
    edges={e["id"]:e for e in sf["edges"]}
    blocks={b["id"]:b for b in sf["blocks"]}
    starts={}
    edge_blocks={}
    for b in fn["blocks"]:
        role, source, edge = b["role"], b["sourceBlock"], b["edge"]
        if role=="edge":
            if edge not in edges or edge in edge_blocks:
                raise Problem("InvalidTransition","one machine edge block per OIR arm",b["id"],actual=edge)
            edge_blocks[edge]=b
            continue
        if edge is not None:
            raise Problem("InvalidTransition","only edge blocks carry an OIR arm identity",b["id"],actual=edge)
        if role in ("prologue","epilogue"):
            if source is not None:
                raise Problem("InvalidTransition","frame block has no OIR block identity",b["id"],actual=source)
        elif role=="source":
            if source not in blocks or source in starts:
                raise Problem("InvalidTransition","one machine entry per OIR block",b["id"],actual=source)
            starts[source]=b["id"]
        elif role not in SUBDIVISIONS or source not in blocks:
            raise Problem("InvalidTransition","registered subdivision of a declared OIR block",b["id"],actual=[role,source])
    same(sorted(starts),sorted(blocks),"every OIR block has a machine entry","/blocks","InvalidTransition")
    same(sorted(edge_blocks),sorted(edges),"every OIR arm has a parallel copy block","/edges","InvalidTransition")
    pro=[b for b in index.values() if b["role"]=="prologue"]
    epi=[b for b in index.values() if b["role"]=="epilogue"]
    if len(pro)!=1 or len(epi)!=1 or fn["blocks"][0]!=pro[0] or pro[0]["successors"]!=[starts[sf["entry"]]]:
        raise Problem("InvalidTransition","unique physical entry and return block","/entry")
    for eid,b in edge_blocks.items():
        edge=edges[eid]; bid=edge["from"]; term=blocks[bid]["terminator"]["id"]
        if (b["sourceBlock"]!=bid or b["successors"]!=[starts[edge["to"]]] or
                any(n["dependencyRef"]!=term for n in b["instructions"]) or b["anchors"]):
            raise Problem("InvalidTransition","source-edge transfer and target",b["id"])
    for b in [pro[0],epi[0]]:
        if b["anchors"] or b["sourceBlock"] is not None or any(n["dependencyRef"] is not None for n in b["instructions"]):
            raise Problem("InvalidOrigin","synthetic frame operations have their own origin",b["id"])
    walked=set()
    reached_edges=set()
    for bid,block in blocks.items():
        sequence=[n["id"] for n in [*block["operations"],block["terminator"]]]
        term=block["terminator"]["opcode"]
        pending=deque([(starts[bid],-1)])
        entries={}; arcs=[]; counted=Counter()
        while pending:
            label,cursor=pending.popleft()
            budget-=1
            if budget<0:raise Problem("ResourceLimit","control path validation budget","/blocks")
            if label in entries:
                if entries[label]!=cursor:raise Problem("InvalidObservationOrder","source positions disagree at machine merge",label)
                continue
            entries[label]=cursor;walked.add(label)
            b=index[label]
            if b["sourceBlock"]!=bid:
                raise Problem("InvalidTransition","machine subdivision crosses its source block",label)
            anchors=defaultdict(list)
            for anchor in b["anchors"]:
                at=anchor["at"]
                if type(at) is not int or not 0<=at<=len(b["instructions"]):
                    raise Problem("InvalidOrigin","anchor offset in machine block",label)
                anchors[at].append(anchor["oirNode"])
            for j in range(len(b["instructions"])+1):
                for node in anchors[j]:
                    cursor+=1;counted[node]+=1
                    if cursor>=len(sequence) or sequence[cursor]!=node:
                        raise Problem("InvalidObservationOrder","OIR sequence on this machine path",label,actual=node)
                if j<len(b["instructions"]) and (cursor<0 or b["instructions"][j]["dependencyRef"]!=sequence[cursor]):
                    raise Problem("InvalidObservationOrder","machine instruction belongs to current OIR operation",b["instructions"][j]["id"])
            if not b["successors"] and (b["terminator"]!="syscall" or cursor<0 or
                    fn["dependencyMap"][sequence[cursor]]["opcode"]!="port.emit034"):
                raise Problem("InvalidTransition","only the laboratory port may stop within a source block",label)
            for dest in b["successors"]:
                target=index[dest]
                if target["role"] in ("edge","epilogue"):
                    if cursor!=len(sequence)-1:
                        raise Problem("InvalidObservationOrder","missing source occurrence before exit",label)
                    if target["role"]=="edge":
                        if edges[target["edge"]]["from"]!=bid:
                            raise Problem("InvalidTransition","foreign operational edge",label)
                        reached_edges.add(target["edge"])
                    if target["role"]=="epilogue" and term not in ("return.unit","return","result.propagate"):
                        raise Problem("InvalidTransition","function exit not permitted at this point",label)
                else:
                    if target["role"] in ("source","prologue"):
                        raise Problem("InvalidTransition","operational transfer requires its edge",label)
                    arcs.append((label,dest));pending.append((dest,cursor))
        same(dict(counted),{n:1 for n in sequence},"one source anchor per operational occurrence",bid,"InvalidOrigin")
        # A machine-only cycle could turn a finite operational step into divergence.
        children=defaultdict(list);degree=dict.fromkeys(entries,0)
        for a,z in arcs:
            children[a].append(z);degree[z]+=1
        ready=[a for a,v in degree.items() if not v];count=0
        while ready:
            a=ready.pop();count+=1
            for z in children[a]:
                degree[z]-=1
                if not degree[z]:ready.append(z)
        if count!=len(entries):raise Problem("InvalidTransition","unexpected cycle inside one OIR block",bid)
    same(sorted(reached_edges),sorted(edges),"every OIR arm reachable from its source","/edges","InvalidTransition")
    expected={b["id"] for b in index.values() if b["role"] not in ("prologue","epilogue","edge")}
    same(sorted(walked),sorted(expected),"no unaccounted machine subdivisions","/blocks","InvalidTransition")
