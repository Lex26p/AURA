"""R16 occurrence identities and decisions captured by the admitting structured checker."""
from contextlib import contextmanager
from functools import lru_cache

from frontend import Diagnostic
from publication import canonical, digest


def node_paths(node, path=()):
    if isinstance(node,list):
        yield node,list(path)
        for i,child in enumerate(node):
            yield from node_paths(child,(*path,i))


def effect_set(op):
    effects=set()
    # The machine ABI vocabulary is also used by export declarations.
    if op in ("read","write","eof") or op.startswith("file."):
        effects.add("io")
    if op.startswith(("file.","dma.","irq.","mmio.","raw.","region.","static.")) or op in (
            "load.ref","store.ref","push","reserve","reserve.result","try.push"):
        effects.add("memory")
    if op.startswith(("dma.","irq.","mmio.","asm.","machine.","start.")) or op in ("unsafe","asm"):
        effects.add("machine")
    if op.startswith("atomic."):
        effects.add("atomic")
    if op.startswith(("worker.","workers.","group.","channel.","snapshot.")) or op in ("with.lock","with.tryLock","with.read"):
        effects.add("task")
    if op.startswith(("raw.","machine.","dma.","irq.","mmio.","unsafe.","asm.")) or op in ("unsafe","asm","loan.raw"):
        effects.add("unsafe")
    for prefix,effect in [("dma.","dma"),("mmio.","mmio"),("irq.","interrupt")]:
        if op.startswith(prefix):
            effects.add(effect)
    if op.startswith("file.") or op in ("read","write","eof","region.open","region.anon","region.file","region.sync",
                                      "region.resize","region.protect","region.close","region.retry"):
        effects.add("syscall")
    if op.startswith(("resource.","region.","file.","dma.")) or op in (
            "move","take","take.variant","replace","drop","push","pop","remove","reserve","reserve.result","try.push"):
        effects.add("resource")
    if op in ("loan","loan.raw","load.ref","store.ref","with.loan","with.elem","with.slice"):
        effects.add("borrow")
    if op in ("bank.new","bank.link","bank.get","bank.swap","link.status"):
        effects.add("memory")
        if op in ("bank.swap","bank.new"):
            effects.add("resource")
    return effects


def loan_record(fact):
    return {"origin":list(fact.origin),"start":fact.start,"end":fact.end,
            "access":"exclusive" if fact.mutable else "read","via":sorted(fact.via),"field":list(fact.field)}


@lru_cache(None)
def recording(base):
    return type("Admitted"+base.__name__,(OccurrenceCapture,base),{})


class OccurrenceCapture:
    def begin_capture(self, definition, instance, body):
        self.definition=definition
        self.source_body=body
        self.occurrence_prefix=definition+("["+instance+"]" if instance!=definition.rsplit(".",1)[1] else "")
        self.source_paths={id(node):path for node,path in node_paths(body)}
        self.records={}
        self.frames=[]
        self.pending={}
        self.canonical_places={}

    @contextmanager
    def checking(self, raw):
        frame={"operands":[]}
        dead=getattr(self,"dead",None)
        before=frozenset(dead) if dead is not None else None
        self.frames.append(frame)
        try:
            yield frame
            if before is not None:
                taken,restored=self.dead-before,before-self.dead
                if taken or restored:
                    frame["affineState"]={"unavailable":[list(p) for p in sorted(taken)],
                                          "reinitialized":[list(p) for p in sorted(restored)]}
        except Diagnostic as exc:
            if not getattr(exc,"context",None) and isinstance(raw,list) and id(raw) in self.source_paths:
                path=self.source_paths.get(id(raw))
                exc.context={"definition":self.definition,"sourcePath":path,
                             "operation":raw[0] if isinstance(raw,list) and raw else raw}
                if exc.code=="StructuredTypeMismatch" and isinstance(exc.detail,list):
                    exc.context["types"]=exc.detail[:2]
                if exc.code in ("UseAfterMove","ReadOnlyLoan","OverlappingLoans","BorrowConflict","NotSync"):
                    exc.context["resource"]=exc.detail
            raise
        finally:
            self.frames.pop()

    def operand(self,value,typ,kind):
        if self.frames:
            self.frames[-1]["operands"].append((value,typ,kind))

    def keep(self,raw,node,typ,frame,role):
        if not isinstance(node,list):
            return
        src=self.source_paths.get(id(raw))
        if src is None:
            return
        # Keep the node alive. Temporary canonical forms can otherwise reuse
        # a Python id before the function has finished admission.
        self.records[id(node)]=(node,src,raw[0],typ,frame,role)

    def release_fact(self,raw,decision):
        path=self.source_paths.get(id(raw))
        if path is not None:
            self.pending[tuple(path)]=decision

    def expression(self,raw,expected=None):
        with self.checking(raw) as frame:
            node,typ=super().expression(raw,expected)
            self.keep(raw,node,typ,frame,"expression")
        self.operand(node,typ,"value")
        return node,typ

    def view_expr(self,raw):
        with self.checking(raw) as frame:
            node,typ,facts=super().view_expr(raw)
            frame["loans"]=[loan_record(f) for f in facts]
            self.keep(raw,node,typ,frame,"expression")
        self.operand(node,typ,"value")
        return node,typ,facts

    def place(self,raw):
        typ=super().place(raw)
        self.operand(raw,typ,"place")
        return typ

    def raw_type(self,raw):
        if isinstance(raw,list):
            with self.checking(raw) as frame:
                typ=super().raw_type(raw)
                from structured_semantic import key
                self.keep(raw,raw,typ,frame,"place")
                form=self.place_forms[key(raw)]
                self.keep(raw,form,typ,frame,"place")
                if id(raw) in self.source_paths:
                    self.canonical_places[id(raw)]=form
        else:
            typ=super().raw_type(raw)
        self.operand(raw,typ,"place")
        return typ

    def admitted_body(self,node):
        """Install the place *at that occurrence* while its lexical binding is known."""
        if not isinstance(node,list):
            return node
        current=self.canonical_places.get(id(node),node)
        children=[self.admitted_body(child) for child in current]
        if all(a is b for a,b in zip(current,children)):
            return current
        info=self.records.get(id(current))
        if info:
            self.records[id(children)]=(children,*info[1:])
        return children

    def consume(self,place):
        typ=super().consume(place)
        if self.frames:
            self.frames[-1].setdefault("moves",[]).append({"from":place,"type":typ})
        return typ

    def verify_access(self,facts):
        super().verify_access(facts)
        if self.frames:
            self.frames[-1].setdefault("checkedAccess",[]).extend(loan_record(f) for f in facts)

    def block(self,rows):
        from frontend import array
        result=[]
        returns=False
        for raw in array(rows):
            with self.checking(raw) as frame:
                entries,terminates=super().block([raw])
                node,=entries
                self.keep(raw,node,"Unit",frame,"statement")
            result.append(node)
            returns=returns or terminates
        return result,returns

    def operations(self,body):
        rows=[]
        def visit(node,path):
            if not isinstance(node,list):
                return
            info=self.records.get(id(node))
            if info is not None:
                _,src,source_op,typ,frame,role=info
                row={"id":self.occurrence_prefix+":body/"+"/".join(map(str,path)),
                     "path":path,"sourcePath":src,"sourceOp":source_op,"opcode":node[0],
                     "role":role,"result":typ,"inputs":typed_inputs(node,frame["operands"]),
                     "effects":sorted(effect_set(source_op))}
                if node[0]=="region.guarded":
                    row["guard"]={"basis":node[1],"pointer":node[2],"onSuccess":node[3][0],
                                  "onFailure":typ}
                    for arg in typed_inputs(node[3],frame["operands"]):
                        row["inputs"].append({**arg,"index":3,"path":[3,*arg["path"]]})
                row.update({k:v for k,v in frame.items() if k!="operands" and v})
                if tuple(src) in self.pending:
                    row["release"]=self.pending[tuple(src)]
                if node[0] in ("call","workers.run"):
                    row["target"]=node[1] if node[0]=="call" else node[2]
                if node[0]=="fn.call":
                    sig=self.p.foreign["signatures"][node[2]]
                    row["foreignSignature"]=sig["id"]
                    row["effects"]=sorted(set(row["effects"])|set(sig["effects"]))
                if source_op=="irq.bind":
                    row["target"]=node[-1][1]
                if source_op in ("with.lock","with.read","with.tryLock"):
                    row["guard"]={"endpoint":node[1],"alias":node[2],"type":self.p.execution_mutexes[node[1]],
                                  "access":"shared" if source_op=="with.read" else "exclusive",
                                  "ends":"scope-exit"}
                if source_op in ("with.slice","with.elem","with.loan"):
                    row["scope"]={"alias":node[1] if source_op=="with.loan" else node[-2],"ends":"scope-exit"}
                    if source_op!="with.loan":
                        row["scope"].update(base=node[1],start=node[2],
                                            count=node[3] if source_op=="with.slice" else 1,
                                            access="exclusive")
                if source_op.startswith("atomic."):
                    row["atomic"]={"place":node[1],"order":node[2]}
                    if source_op=="atomic.compareExchange":
                        row["atomic"]["failureOrder"]=node[3]
                if source_op in ("channel.send","try.push"):
                    row["transfer"]={"source":node[2],"success":"destination","refusal":"source"}
                if source_op=="channel.receive":
                    row["transfer"]={"destination":node[2],"success":"initialized","refusal":"unchanged"}
                if source_op=="return":
                    row["lifetimeBasis"]=getattr(self,"basis",None)
                if source_op=="machine.asm":
                    row["instructionContract"]=self.source_body_at(src)[1]
                rows.append(row)
            for i,child in enumerate(node):
                visit(child,[*path,i])
        visit(body,[])
        return rows

    def source_body_at(self,path):
        value=self.source_body
        for index in path:
            value=value[index]
        return value


def typed_inputs(node,operands):
    """Relate actual, admitted values/places to the normalized operands.

    Provider arguments are tagged descriptors. Keep their payload path so the
    original nominal type survives even where transport uses one machine word.
    """
    result=[]
    unused=list(operands)
    for i,v in enumerate(node[1:],1):
        path=[i]
        # Names, tags, endpoint identifiers and immediate selectors are not
        # values even if a lexical binding happens to have the same spelling.
        op=node[0]
        if i==1 and op in ("region.provider.op","machine.device","call","record","variant","as","as.ok",
                            "fn.null","fn.addr","abi.bits","machine.insn","with.loan","static.read","static.write"):
            continue
        if (i==2 and op in ("is","is.place","payload","payload.place","take.variant","field","member",
                             "variant","workers.run","fn.call","abi.word") or
                op in ("int","empty","sizeof","alignof","offsetof")):
            continue
        if op.startswith("atomic.") and (i<=2 or i==3 and op=="atomic.compareExchange"):
            continue
        if op.startswith("channel.") and i==1 or op in ("with.lock","with.read","with.tryLock") and i<=2:
            continue
        if isinstance(v,list) and len(v)==2 and v[0] in ("place","word","temporary"):
            path.append(1)
            v=v[1]
        for j,(value,typ,kind) in enumerate(unused):
            if type(value) is type(v) and value==v:
                result.append({"index":i,"path":path,"type":typ,"kind":kind})
                del unused[j]
                break
    return result


def complete(program,plan):
    if program.execution_model:
        from execution_ownership import transferable
    functions={f["id"]:f for f in plan["functions"]}
    for name,layout in plan["types"].items():
        layout["identity"]=program.type_origins.get(name,"core."+name)
        layout["version"]=1
        layout["ownership"]="copy" if layout["copy"] else "move"
        layout.setdefault("representation",layout["kind"])
        layout["lifetime"]="borrowed" if layout.get("borrowed") or layout["kind"]=="slice" else "owned-value"
        if program.execution_model:
            layout["send"]=transferable(program,name)
            layout["sync"]=transferable(program,name,shared=True)
    for fn in functions.values():
        effects={e for op in fn["operations"] for e in op["effects"]}
        targets=sorted({op["target"] for op in fn["operations"] if "target" in op})
        fn["calls"]=targets
        fn["directEffects"]=sorted(effects)
        fn["effects"]=sorted(effects)
        fn["abi"]="aura-private/1"
        fn["parameterModes"]=["exclusive" if len(p)==3 else plan["types"][p[1]]["ownership"] for p in fn["params"]]
        fn["resultMode"]=plan["types"][fn["result"]]["ownership"]
        fn["domain"]="worker-reachable" if fn["id"] in plan.get("workerFunctions",[]) else "entry-or-private"
        fn["cleanup"]=[p[0] for p in reversed(fn["locals"]) if not plan["types"][p[1]]["copy"]]
        fn["cleanup"].extend(p[0] for p in reversed(fn["params"]) if len(p)==2 and not plan["types"][p[1]]["copy"])
    changed=True
    while changed:
        changed=False
        for fn in functions.values():
            effects=set(fn["directEffects"])
            for target in fn["calls"]:
                effects.update(functions[target]["effects"])
            ordered=sorted(effects)
            if ordered!=fn["effects"]:
                fn["effects"]=ordered
                changed=True
    for fn in functions.values():
        for op in fn["operations"]:
            layout=plan["types"][op["result"]]
            op["resultMode"]=layout["ownership"]
            if layout["kind"]=="sum":
                op["variants"]=[name for name,_ in layout["variants"]]
            for operand in op["inputs"]:
                operand["ownership"]=plan["types"][operand["type"]]["ownership"]
            if "target" in op:
                op["targetDefinition"]=functions[op["target"]]["definition"]
                op["effects"]=sorted(set(op["effects"])|set(functions[op["target"]]["effects"]))
    if program.machine_model:
        from machine_abi import EFFECTS
        for name,binding in program.foreign["bindings"].items():
            if "function" in binding:
                fn=functions[binding["function"]]
                allowed=program.foreign["signatures"][binding["signature"]]["effects"]
                missing=(set(fn["effects"]) & EFFECTS)-set(allowed)
                if missing:
                    exc=Diagnostic("ForeignEffect",name,"semantic","frontend")
                    exc.context={"definition":fn["definition"],"operation":"export","effects":sorted(missing)}
                    raise exc


def sir(plan):
    """Portable typed projection with an edge back to the exact admitted plan."""
    return {"format":"AURA.Core1.SIR/2","parent":digest(canonical(plan)),"entry":plan["entry"],
            "types":plan["types"],
            "functions":[{"instance":f["id"],**{k:f[k] for k in (
                "definition","params","result","locals","abi","parameterModes","resultMode","lifetimeBasis",
                "cleanup","domain","calls","directEffects","effects","operations")}} for f in plan["functions"]],
            "profiles":{k:plan[k] for k in ("foreign","atomics","workerFunctions","executionChannels",
                "executionMutexes","startup","specializations") if k in plan}}
