"""Check the structured private ABI and control/atomic rules against decoded code."""
from consistency_destination import check_destination
from consistency_machine import branch_target, require
from consistency_trace import at
from structured_backend import asm_name


def frame_operand(raw, opcode, reg):
    """Decode REX.W instruction REG,[rbp+disp] or its store counterpart."""
    if len(raw)<4 or raw[:2]!=bytes([0x48,opcode]):
        return None
    modrm=raw[2]
    mode=modrm>>6
    if modrm&0x3f!=reg*8+5 or mode not in (1,2):
        return None
    return int.from_bytes(raw[3:],"little",signed=True)


def abi_prologue(code, fn, trace, step):
    name=fn["definition"]
    require(fn["abi"]=="aura-private/1","StageABIMismatch",name,fn["abi"])
    require(len(code)>=4 and code[0]==b"\x55" and code[1]==b"\x48\x89\xe5"
            and code[2][:3] in (b"\x48\x81\xec",b"\x48\x83\xec")
            and int.from_bytes(code[2][3:],"little",signed=True)==trace["frameBytes"]
            and frame_operand(code[3],0x89,7)==-step,"StageABIMismatch",name,"frame / result address")
    require(len(trace["params"])==len(fn["params"]),"StageABIMismatch",name,"parameter count")
    for i,(p,binding) in enumerate(zip(fn["params"],trace["params"])):
        read,store=code[4+2*i:6+2*i]
        disp=i*8
        mode=0 if disp==0 else 1 if disp<=127 else 2
        encoded=bytes([0x48,0x8b,0x06|(mode<<6)])+disp.to_bytes((0,1,4)[mode],"little")
        require(binding==[p[0],p[1],-(2+i)*step] and read==encoded and
                frame_operand(store,0x89,0)==binding[2],"StageOperandMismatch",name,p[0])


def declarations(plan,fn):
    step=16 if plan.get("machineModel") else 8
    depth=step
    places={}
    for name,typ,*_ in fn["params"]:
        depth+=step
        places[name]=(typ,-depth,True)
    for name,typ in fn["locals"]:
        size=plan["types"][typ]["words"]*8
        depth+=(size+step-1)//step*step
        places[name]=(typ,-depth,False)
    return places


def call_operands(plan,fn,row,frame,instructions,target,results,paths,places):
    op=row["id"]
    dest,base,sources=frame
    require(len(sources)==len(target["params"]) and dest==results.get(op),
            "StageOperandMismatch",op,"parameter / result frame")
    calls=[i for i,(_,_,_,_,line) in enumerate(instructions) if line=="call "+asm_name(target["id"])]
    require(len(calls)==1 and calls[0]>=2,"StageRelocationMismatch",op,"application callee")
    i,=calls
    code=[r[2] for r in instructions[:i]]
    require(frame_operand(code[-2],0x8d,7)==dest and frame_operand(code[-1],0x8d,6)==base,
            "StageOperandMismatch",op,"RDI result / RSI argument table")
    args=at(fn["body"],row["path"])[2:]
    previous=-1
    for j,(param,source,arg) in enumerate(zip(target["params"],sources,args,strict=True)):
        offset=base+j*8
        stores=[k for k,r in enumerate(code) if frame_operand(r,0x89,0)==offset]
        stores=[k for k in stores if k>previous and (source is None or
                k and frame_operand(code[k-1],0x8d,0)==source)]
        require(stores and ((len(param)==3)==(source is None)),
                "StageOperandMismatch",op,{"argument":j,"type":param[1],"offset":offset})
        last=stores[-1]
        group=code[previous+1:last]
        previous=last
        sub=paths.get((*row["path"],2+j))
        if sub and source is not None:
            require(results.get(sub["id"])==source and sub["result"]==param[1],
                    "StageOperandMismatch",op,{"argument":j,"source":sub["id"]})
        if isinstance(arg,str) and arg.split(".")[0] in places:
            root,*members=arg.split(".")
            typ,home,indirect=places[root]
            delta=0
            for member in members:
                d=plan["types"][typ]
                field,= [(i,t) for i,(key,t) in enumerate(d["fields"]) if key==member]
                i,typ=field
                delta+=d["offsets"][i]
            reg=0 if source is None else 6
            require(typ==param[1] and any(frame_operand(instruction,0x8b if indirect else 0x8d,reg)==home
                    for instruction in group),"StageOperandMismatch",op,{"argument":j,"declaration":arg})
            if delta:
                suffix="%rax" if source is None else "%rsi"
                require(any(r[4] in (f"addq ${delta},{suffix}",f"movabsq ${delta},%r11")
                            for r in instructions),"StageLayoutMismatch",op,{"argument":j,"offset":delta})


def atomic(plan,row,instructions):
    op=row["opcode"]
    contract=row["atomic"]
    bits=plan["types"][plan["atomics"][contract["place"]]["scalar"]]["size"]*8
    isbyte=int(bits!=8)
    alu=op.split(".")[1]
    if alu=="load":
        stem=[0x8a+isbyte,0x02]
    elif alu=="store" and contract["order"]!="SequentiallyConsistent":
        stem=[0x88+isbyte,0x0a]
    elif alu in ("store","exchange"):
        stem=[0x86+isbyte,0x0a]
    elif alu in ("fetchAdd","fetchSub"):
        stem=[0x0f,0xc0+isbyte,0x0a]
    else:
        stem=[0x0f,0xb0+isbyte,0x02 if alu.startswith("fetch") else 0x0a]
    locked=alu not in ("load","store","exchange")
    def matches(raw):
        head=raw[:-len(stem)]
        wide=any(0x48<=x<=0x4f for x in head)
        return (raw.endswith(bytes(stem)) and (0xf0 in head)==locked
                and (0x66 in head)==(bits==16) and wide==(bits==64))
    getter="aura_execution_atomic_"+contract["place"].encode("ascii").hex()
    require(any(matches(r[2]) for r in instructions) and any(r[4]=="call "+getter for r in instructions),
            "StageAtomicMismatch",row["id"],{"place":contract["place"],"bits":bits,"order":contract["order"]})


def inspect_function(plan,fn,trace,labels,by_line,obj,symbols,targets,edges_by_owner):
    fid=fn["id"]
    symbol=asm_name(fid)
    require(symbol in obj.by_name,"StageSymbolMismatch",fid,symbol)
    sym=obj.by_name[symbol]
    operations={r["id"]:r for r in fn["operations"]}
    own={}
    instructions=[]
    edges=[]
    spans=[]
    relocations=[]
    visited=set(trace["visited"])
    paths={tuple(row["path"]):row for row in operations.values()}
    places=declarations(plan,fn)
    for start,stop,owner in trace["lines"]:
        require(owner is None or owner in operations,"StageControlMismatch",fid,owner)
        for line_no in range(start,stop):
            if line_no not in by_line:
                continue
            rec=by_line[line_no]
            section,off,code,_,line=rec
            require(section==sym.section and sym.address<=off<sym.address+sym.size,
                    "StageControlMismatch",owner or fid,"occurrence outside symbol")
            instructions.append(rec)
            own.setdefault(owner,[]).append(rec)
            if spans and spans[-1][2]==owner and spans[-1][1]==off:
                spans[-1][1]=off+len(code)
            else:
                spans.append([off,off+len(code),owner])
            target=branch_target(code,off)
            if target is not None:
                mnemonic,label=line.split()
                require(labels.get(label)==(section,target) and sym.address<=target<sym.address+sym.size,
                        "StageControlMismatch",owner or fid,"branch outside admitted label scope")
                edge=[off,target,mnemonic,owner]
                edges.append(edge)
                edges_by_owner.setdefault((fid,owner),[]).append(edge)
    require(instructions and spans[0][0]==sym.address and spans[-1][1]==sym.address+sym.size
            and all(a[1]==b[0] for a,b in zip(spans,spans[1:])),"StageControlMismatch",fid,"code coverage")
    abi_prologue([r[2] for r in instructions],fn,trace,16 if plan.get("machineModel") else 8)
    destination = check_destination(plan, fn, trace, instructions, own, labels)
    reloc_sites={r["offset"]:r for r in obj.relocs if r["section"]==sym.section
                 and sym.address<=r["offset"]<sym.address+sym.size}
    for owner,rows in own.items():
        for _,off,code,_,line in rows:
            if line.startswith("call ") and not line.startswith("call *"):
                name=line.split()[1]
                site=reloc_sites.get(off+1)
                require(name in symbols,"StageSymbolMismatch",owner or fid,name)
                require(code==b"\xe8\0\0\0\0" and site and site["symbol"]==name and site["addend"]==-4
                        and site["kind"] in ("R_X86_64_PC32","R_X86_64_PLT32"),"StageRelocationMismatch",owner or fid,name)
    for off,site in sorted(reloc_sites.items()):
        relocations.append([off,site["kind"],site["symbol"],site["addend"],symbols[site["symbol"]]])
    for op,row in operations.items():
        kind=row["opcode"]
        require(op in visited,"StageControlMismatch",op,"lowering omitted")
        owned=own.get(op,[])
        op_edges=edges_by_owner.get((fid,op),())
        if kind in ("if","while","match"):
            path=row["path"]
            extent=[(rec[1],rec[1]+len(rec[2])) for child,rs in own.items() if child and
                    operations[child]["path"][:len(path)]==path for rec in rs]
            begin=min(p[0] for p in extent)
            end=max(p[1] for p in extent)
        if kind in ("if","while"):
            jump=[e for e in op_edges if e[2]=="jmp"]
            cond=[e for e in op_edges if e[2] in ("je","jz")]
            require(len(cond)==1 and len(jump)==1,"StageControlMismatch",op,"conditional edge count")
            width=next(len(r[2]) for r in owned if r[1]==jump[0][0])
            require(cond[0][0]<jump[0][0] and cond[0][1]==jump[0][0]+width
                    and jump[0][1]==(begin if kind=="while" else end),
                    "StageControlMismatch",op,"condition / exit / back edge")
        elif kind=="match":
            args=at(fn["body"],row["path"])
            tags=[p[0] for p in args[2]]
            destinations=[e for e in op_edges if e[2]=="jmp"]
            cond=[e for e in op_edges if e[2]=="jne"]
            require(len(cond)==len(tags) and len(destinations)==len(tags)+1,
                    "StageControlMismatch",op,"variant arms / fallback")
            sizes={r[1]:len(r[2]) for r in owned}
            require(all(skip[1]==exit_[0]+sizes[exit_[0]] and exit_[1]==end for skip,exit_ in zip(cond,destinations))
                    and destinations[-1][1]==labels[trace["trap"]][1],
                    "StageControlMismatch",op,"arm dispatch / join / invalid tag")
        elif kind=="return":
            require(any(e[2]=="jmp" and e[1]==labels[trace["end"]][1] for e in op_edges),
                    "StageControlMismatch",op,"return to function epilogue")
        elif kind=="call":
            require(op in trace["calls"],"StageOperandMismatch",op,"missing argument frame")
            call_operands(plan,fn,row,trace["calls"][op],owned,targets[row["target"]],trace["results"],paths,places)
        elif kind=="move":
            size=plan["types"][row["result"]]["size"]
            load={1:b"\x8a\x06",2:b"\x66\x8b\x06",4:b"\x8b\x06",8:b"\x48\x8b\x06"}.get(size,b"\xf3\xa4")
            require(any(r[2]==load for r in owned) and any(r[2]==b"\xf3\xaa" for r in owned),
                    "StageOperandMismatch",op,"move / invalidate source storage")
        elif kind in ("offsetof","sizeof","alignof"):
            args=at(fn["body"],row["path"])
            desc=plan["types"][args[1]]
            value=(desc["offsets"][[name for name,_ in desc["fields"]].index(args[2])] if kind=="offsetof" else
                   desc["align" if kind=="alignof" else "size"])
            require(any(r[2]==b"\x48\xb8"+value.to_bytes(8,"little") for r in owned),
                    "StageLayoutMismatch",op,{"operation":kind,"value":value})
        if "atomic" in row:
            atomic(plan,row,owned)
    return {"edges":edges,"entry":sym.address,"epilogue":labels[trace["end"]][1],"trap":labels[trace["trap"]][1]}, {
        "symbol":symbol,"address":symbols[symbol],"size":sym.size,"section":sym.section,
        "spans":spans,"relocations":relocations,"argumentFrames":trace["calls"],
        **({"directDestination":destination} if destination is not None else {})}
