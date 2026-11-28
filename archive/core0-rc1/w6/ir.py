"""Read stored W5 evidence. Independent W6 obligations precede supplemental W2–W4 checks."""
from .canonical import Source, OPS, FORMS, arms, demand, digest, equal, nodes, source_values, unique, wire
from .common import Issue, parse, sha
from .physical_numeric import sample


def read(files, name, manifest):
    path="module."+name
    if path not in files:
        raise Issue("MissingIR",path,"Unknown")
    raw=files[path]
    obj=parse(raw)
    equal(raw==wire(obj),True,"IRCanonicalEncoding",path)
    key=name+"Hash"
    expected=digest(name,{k:v for k,v in obj.items() if k!=key})
    equal(obj[key],expected,"IRDigest",path+"/"+key)
    equal(obj[key],manifest[key],"IRManifestLink",path+"/"+key)
    for field in ("project","root","revision"):
        equal(obj[field],manifest[field],"IRSourceIdentity",path+"/"+field)
    return obj


def lookup_ref(ref, types, params, blocks):
    if "node" in ref:
        return types[ref["node"]]
    if "block" in ref:
        return blocks[ref["block"],ref["param"]]
    if "param" in ref:
        return params[ref["param"]]
    return {"u8":"U8","u32":"U32","bool":"Bool","unit":"Unit"}[next(iter(ref))]


def content(t):
    return t.get("place",t.get("to",t)) if isinstance(t,dict) else t


def reported(exc, family):
    if hasattr(exc,"report"):
        item=exc.report().get("diagnostic",{})
        return Issue(family+"."+item.get("code","Invalid"),item,
                     "Unknown" if item.get("code") in ("ResourceLimit","InvalidEvidence") else "Rejected")
    return Issue(family+".Malformed",str(exc))


def supplemental_sir(source,s):
    # Broad second check of complex region substitution, alias and path joins.
    # This W2 checker shares type/ownership algorithms with W2 production.
    from w1.frontend import Result
    from w2.validator import validate_sir
    model={k:s[k] for k in ("project","revision","root","schemaVersions","languageProfile","targetProfile",
                             "originMap","importGraph","exportIndex")}
    model.update(status="StructurallyValid",packages=source.packages,resolvedModules=s["modules"])
    pinned=Result(s["revision"],s["root"],0,s["project"],wire(model))
    out=validate_sir(s,pinned)
    if out["status"]!="Accepted":
        d=out["diagnostic"]
        raise Issue("W2."+d["code"],d,out["status"])


def check_source_projection(source,s):
    declared=sorted((list(k) for k,d in source.defs.items() if d["kind"]=="function"))
    equal([f["id"] for f in s["functions"]],declared,"SourceFunctionIndex","/sir/functions")
    equal(s["originMap"],source.origins,"SourceOriginMap","/sir/originMap")
    equal(sorted(s["exportIndex"],key=wire),sorted(source.exports,key=wire),"SourceExports","/sir/exports")
    equal(sorted(s["importGraph"]["edges"],key=wire),sorted(source.routes,key=wire),"SourceBindings","/sir/imports")
    modules=s["modules"]
    equal(sorted(modules),sorted([pid,mid] for mid,pid in source.owners.items()),"SourceModules","/sir/modules")
    equal(s["importGraph"]["order"],modules,"SourceModules","/sir/importGraph/order")
    positions={tuple(k):i for i,k in enumerate(modules)}
    for r in source.routes:
        demand(positions[tuple(r["to"])] < positions[tuple(r["from"])],"SourceModuleCycle","/sir/modules")
    proj=source.primary["project"]
    equal(s["schemaVersions"],{k:proj[k] for k in ("schema","numeric","codecs","operations","cj1")},
          "SourceVersions","/sir/schemaVersions")
    equal([s["languageProfile"],s["targetProfile"]],[[proj["profile"],proj["modules"]],proj["platform"]],
          "SourceProfile","/sir/profiles")
    equal(s["projects"],[{"input":p["project"],"revision":p["revisionID"],"root":p["revision"]["root"]}
                         for p in source.packages],"SourceClosure","/sir/projects")
    for row in s["types"]:
        k=tuple(row["key"]); d=source.defs[k]
        equal(row["kind"],d["kind"],"SourceType","/sir/types/"+"/".join(k))
        for name in ("variants","fields","type","initial"):
            if name in d:
                equal(row[name],source.qualified(d[name]),"SourceType","/sir/types/"+"/".join(k)+"/"+name)


def sir_checks(s,source):
    check_source_projection(source,s)
    occurrences=loans=moves=0
    for f in s["functions"]:
        k=tuple(f["id"]); d=source.defs[k]["body"]; base="/sir/"+"/".join(k)
        declared=source.qualified(d["contract"])
        equal(f["signature"],declared,"Signature",base)
        equal(f["entry"],d["entry"],"ControlEntry",base)
        equal([b["id"] for b in f["blocks"]],[b["id"] for b in d["blocks"]],"SourceBlocks",base)
        ts={n["id"]:n["type"] for b in f["blocks"] for n in nodes(b)}
        ps={p["id"]:p["type"] for p in declared["parameters"]}
        bs={(b["id"],p["id"]):source.qualified(p["type"]) for b in d["blocks"] for p in b["parameters"]}
        for b,orig in zip(f["blocks"],d["blocks"],strict=True):
            equal(b["parameters"],source.qualified(orig["parameters"]),"BlockTypes",base+"/"+b["id"])
            equal([n["id"] for n in nodes(b)],[n["id"] for n in nodes(orig)],"SourceOrder",base+"/"+b["id"])
            current=None
            for n,p in zip(nodes(b),nodes(orig),strict=True):
                op=p["op"]; path=base+"/"+b["id"]+"/"+p["id"]; occurrences+=1
                equal({key:n[key] for key in p},p,"SourceOccurrence",path)
                equal(n["origin"],{"project":k[0],"module":k[1],"definition":k[2],"block":b["id"],
                                   "node":p["id"],"op":op,"version":p["version"],"revision":source.revs[k[0]]},
                      "SIROrigin",path)
                refs=list(source_values(p))
                types=[lookup_ref(ref,ts,ps,bs) for ref in refs]
                equal(n["operands"],[{"value":v,"type":t} for v,t in zip(refs,types)],"SIROperand",path)
                a=p["args"]; errors=OPS[op]["errors"]
                typ=n["type"]
                if op.startswith(("u8.","u32.")):
                    equal(types,OPS[op]["inputs"],"NumericOperandType",path)
                    r=OPS[op]["result"]
                    typ={"result":r} if r in FORMS else r
                elif op=="call":
                    tgt=source.callee(k,a[0])
                    equal(n["callee"],list(tgt),"CallTarget",path)
                    typ=source.qualified(source.defs[tgt]["body"]["contract"]["result"])
                    if isinstance(typ,dict) and "result" in typ: errors=FORMS[typ["result"]]["errors"]
                elif op=="return":
                    equal(types[0],declared["result"],"ReturnType",path); typ=None
                elif op in ("copy","move"):
                    typ=types[0].get("place",types[0]) if isinstance(types[0],dict) else types[0]
                elif op=="stack.place":typ={"place":source.qualified(a[0])}
                elif op=="static.place":
                    loc=a[0]; target=(source.owners[loc["module"]],loc["module"],loc["def"])
                    typ={"place":source.qualified(source.defs[target]["type"])}
                elif op=="ref.load":typ=content(types[0])
                elif op in ("borrow.end","ref.store","port.emit034"):typ="Unit"
                elif op in ("enum.make","record.make","array.make"):typ=source.qualified(a[0])
                elif op=="record.field":
                    loc=content(types[0])["nominal"]
                    dc=source.defs[loc["project"],loc["module"],loc["def"]]
                    typ={"place":source.qualified(next(field["type"] for field in dc["fields"] if field["id"]==a[1]))}
                elif op.startswith("borrow."):
                    demand(n["type"]["ref"]==op.split(".")[1],"BorrowMode",path)
                    equal(n["type"]["to"],content(types[0]),"BorrowType",path)
                elif op in ("result.ok","result.err"):
                    typ={"result":a[0]}
                    if op=="result.err":errors=[a[1]]
                elif op=="port.write":
                    typ={"result":"U32.ShortWrite.WriteFailure"}
                if OPS[op]["terminator"]:
                    typ=None
                if op=="result.propagate":
                    mapped={item["to"] for item in a[2]}
                    errors=[e for e in FORMS[declared["result"]["result"]]["errors"] if e in mapped]
                equal(n["type"],typ,"SIRType",path)
                equal(n["errors"],errors,"SIRError",path)
                if op.startswith("port."):
                    demand({"kind":"Emit","port":"stdout"} in n["effects"],"SIREffect",path)
                state=n["memory"]
                if state is None:continue
                cert=f["memory"]["states"]
                if current is not None:
                    equal(sorted(state["before"]),sorted(current),"OwnershipContinuity",path)
                current=state["after"]
                after=[cert[key] for key in current]
                if op in ("borrow.read","borrow.write"):
                    demand(all(any(loan["id"]==n["id"] and loan["right"]["mode"]==n["type"]["ref"] for loan in st["loans"])
                               for st in after),"BorrowAcquisition",path)
                    loans+=1
                elif op=="move":
                    moves+=1
                    if types[0] in ("U8","U32","Bool") and "node" in a[0]:
                        demand(all("node:"+a[0]["node"] in st["moved"] for st in after),"MoveWitness",path)
                elif op=="borrow.end" and "node" in a[0]:
                    borrower=a[0]["node"]
                    demand(all(all(row["id"]!=borrower for row in st["loans"]) for st in after),"BorrowRelease",path)
        for key,st in f["memory"]["states"].items():
            equal(key,digest("memory-state",st),"OwnershipStateDigest",base+"/states")
            active={l["id"] for l in st["loans"]}
            for right in st["rights"].values():
                if "invalid" not in right:
                    demand(set(right["via"])<=active,"BorrowLifetime",base+"/states/"+key)
    supplemental_sir(source,s)
    return {"occurrences":occurrences,"loanAcquisitions":loans,"moves":moves,
            "independent":["canonical occurrences, signatures, nominal identities and operand types","numeric/type/error contracts",
                           "borrow acquisition, release, move witnesses, state continuity and hashes","observed Emit and direct calls"],
            "supplemental":"W2 type checking, region substitution and full path-sensitive ownership analysis share code with production W2"}

def vid(ref):
    if "node" in ref:return "v:"+ref["node"]
    if "block" in ref:return "arg:"+ref["block"]+":"+ref["param"]
    if "param" in ref:return "p:"+ref["param"]
    name,val=next(iter(ref.items()))
    return "lit:"+name+":"+str(val).lower()


def oir_checks(o,s):
    from w3.validation import check_artifact
    for field in ("sirHash","functions","projects","modules","types","originMap"):
        if field!="functions":equal(o[field],s[field],"OIRSourceLink","/oir/"+field)
    equal([f["id"] for f in o["functions"]],[f["id"] for f in s["functions"]],"OIRFunctions","/oir/functions")
    edges_count=dep_count=0
    for f,sf in zip(o["functions"],s["functions"]):
        key="/oir/"+"/".join(f["id"])
        for field in ("entry","signature","effects","memory","stack"):
            equal(f[field],sf[field],"OIRSourceLink",key+"/"+field)
        rows=unique(f["values"],lambda x:x["id"],key+"/values")
        edges=unique(f["edges"],lambda x:(x["from"],x["arm"]),key+"/edges")
        if len(f["blocks"])!=len(sf["blocks"]):raise Issue("OIRBlocks",key)
        for block,sb in zip(f["blocks"],sf["blocks"]):
            bid=sb["id"]; p=key+"/"+bid
            equal(block["id"],bid,"OIRBlock",p)
            src_nodes=nodes(sb)
            equal([n["origin"]["node"] for n in nodes(block)],[n["id"] for n in src_nodes],"OIROrder",p)
            st=sb["terminator"]; arms_map=dict(arms(st))
            equal(sorted(arm for frm,arm in edges if frm==bid),sorted(arms_map),"CFGEdge",p+"/"+st["id"])
            for arm,target in arms_map.items():
                e=edges[bid,arm];ep=p+"/"+e["id"]
                equal(e["to"],target["target"],"CFGTarget",ep)
                refs=[vid(ref) for ref in target["args"]]
                if arm=="Ok" and st["op"] in ("array.read","result.propagate","matchResult"):
                    payload=e["arguments"][0]
                    equal(rows[payload]["definition"],{"kind":"payload","edge":e["id"],"node":"op:"+st["id"]},"SSAPayload",ep)
                    refs.insert(0,payload)
                equal(e["arguments"],refs,"SSAEdgeArguments",ep)
                edges_count+=1
            seen_ports={}
            for on,sn in zip(nodes(block),src_nodes):
                path=p+"/"+on["id"]; dep=on["dependencies"]
                for field in ("args","type","callee","errors","effects","memory","halts"):
                    equal(on[field],sn[field],"OIRSourceLink",path+"/"+field)
                equal(on["opcode"],sn["op"],"OIROpcode",path)
                equal(on["id"],"op:"+sn["id"],"OIROrigin",path)
                equal(on["origin"]["sirNode"],sn["id"],"OIROrigin",path)
                operands=[{"value":vid(r["value"]),"type":r["type"]} for r in sn["operands"]]
                equal(on["operands"],operands,"SSAOperand",path)
                equal(dep["data"],[a["value"] for a in operands],"SSAData",path)
                for a in operands:
                    equal(rows[a["value"]]["type"],a["type"],"SSAType",path+"/"+a["value"])
                if on["result"] is not None:
                    v=rows[on["result"]]
                    equal([v["type"],v["definition"]],[sn["type"],{"kind":"operation","node":on["id"]}],"SSADefinition",path)
                if on["memory"] is None:continue
                dep_count+=sum(len(dep[g]) for g in ("memory","effect","error","publication"))
                def obligation(group,producer,reason,resource):
                    demand(any(r["from"]==producer and r["kind"]==reason and r["resource"]==resource for r in dep[group]),
                           "Dependency."+group,path+"/"+group,[producer,reason,resource])
                for r in on["memory"]["reads"]:
                    for writer in r["reachingWrites"]:
                        obligation("memory","op:"+writer,"reaching-write",r["place"]["region"])
                if on["errors"] or on.get("callBoundary",{}).get("errors"):
                    obligation("error","$entry","checked-outcome","Result")
                for e in on["effects"]:
                    if e["kind"]=="Emit":
                        port=e["port"]
                        obligation("effect","$entry","port-entry",port)
                        if port in seen_ports:obligation("effect",seen_ports[port],"port-order",port)
                        seen_ports[port]=on["id"]
                if on["opcode"] in ("return","return.unit","result.propagate"):
                    obligation("publication","$entry","return-context","completion")
    try:
        check_artifact(o,s,100000)
    except Exception as exc:
        raise reported(exc,"W3") from exc
    return {"cfgArms":edges_count,"typedDependencies":dep_count,
            "independent":["source operation order","CFG targets and carried values","SSA operand bindings and data dependencies",
                           "reaching-write, port, first-error and completion obligations"],
            "supplemental":"W3 standalone validator checks all path/loop dependency classes, dominance and access footprints"}


def abi_for(sig,decls):
    t=sig["result"]
    indirect=False
    if isinstance(t,dict):
        indirect=(("result" in t and FORMS[t["result"]]["codec"]=="out8/1") or "array" in t or
                  ("nominal" in t and decls[tuple(t["nominal"][k] for k in ("project","module","def"))]=="record"))
    regs=("rdi","rsi","rdx","rcx","r8","r9")
    i=int(indirect); args=[]
    for p in sig["parameters"]:
        arg={"id":p["id"],"kind":"unit"}
        if p["type"]!="Unit":
            if i<len(regs):arg.update(kind="register",reg=regs[i])
            else:arg.update(kind="stack",offset=16+8*(i-len(regs)))
            i+=1
        args.append(arg)
    return {"result":"hidden" if indirect else "unit" if t=="Unit" else "direct","arguments":args,"stackBytes":8*max(0,i-6)}


def mir_checks(m,o):
    from w4.validation import check_mir
    decls={tuple(d["key"]):d["kind"] for d in o["types"]}
    equal(m["oirHash"],o["oirHash"],"MIRSourceLink","/mir/oirHash")
    equal([f["id"] for f in m["functions"]],[f["id"] for f in o["functions"]],"MIRFunctions","/mir/functions")
    slots=anchors=probes=0
    for f,src in zip(m["functions"],o["functions"]):
        base="/mir/"+"/".join(f["id"]); p=f["plan"]
        equal(f["signature"],src["signature"],"MachineSignature",base)
        equal(p["abi"],abi_for(src["signature"],decls),"MachineABI",base+"/plan/abi")
        equal(f["effects"],src["effects"],"MachineEffect",base)
        occupied=[]
        demand(p["frameBytes"]%16==0,"MachineFrame",base)
        for name,h in p["slots"].items():
            lo,hi=-h["offset"],-h["offset"]+h["size"]
            demand(0<h["size"] and -p["frameBytes"]+p["outgoingBytes"]<=lo<hi<=0 and
                   h["align"] in (1,2,4,8) and lo%h["align"]==0,"StackSlot",base+"/slots/"+name)
            occupied.append((lo,hi,name));slots+=1
        occupied.sort()
        for prev,nxt in zip(occupied,occupied[1:]):
            demand(prev[1]<=nxt[0],"StackSlotOverlap",base+"/slots",[prev[2],nxt[2]])
        vals={v["id"]:v for v in src["values"]}
        equal(sorted(p["values"]),sorted(vals),"RegisterHomes",base)
        for name,h in p["values"].items():
            v=vals[name]
            equal(p["valueInfo"][name]["type"],v["type"],"MachineValueType",base+"/"+name)
            equal(p["valueInfo"][name]["definition"],v["definition"],"MachineValueDefinition",base+"/"+name)
            if h["kind"]=="reg":
                demand(h["reg"] in ("rbx","r12","r13","r14","r15"),"RegisterHome",base+"/"+name)
                for live in p["interference"].get(name,[]):
                    demand(p["values"][live].get("reg")!=h["reg"],"RegisterInterference",base+"/"+name,live)
            if h["kind"]=="stack":demand(h["slot"] in p["slots"],"StackSlot",base+"/"+name)
        blocks=unique(f["blocks"],lambda b:b["id"],base+"/blocks")
        points={n["id"]:n for b in src["blocks"] for n in nodes(b)}
        starts={}
        for b in blocks.values():
            for mark in b["anchors"]:
                nid=mark["oirNode"]
                demand(nid not in starts,"MachineAnchor",base+"/"+nid)
                starts[nid]=b,mark["at"]
            if b["successors"]:
                actual=[n["operands"][0] for n in b["instructions"] if n["mnemonic"].startswith("j")]
                equal(actual,[blocks[k]["label"] for k in b["successors"]],"MachineBranch",base+"/"+b["id"])
            for inst in b["instructions"]:
                org=inst["origin"]; nid=inst["dependencyRef"]
                equal(org["oirNode"],nid,"MachineOrigin",base+"/"+inst["id"])
                if nid is not None:
                    n=points[nid]; srcorg=n["origin"]
                    for k in ("module","project","root","revision","definition"):
                        equal(org[k],srcorg[k],"MachineOrigin",base+"/"+inst["id"])
                    equal([org["sourceOp"],org["sourceNode"]],[n["opcode"],srcorg["node"]],"MachineOrigin",base+"/"+inst["id"])
        equal(sorted(starts),sorted(points),"MachineAnchor",base)
        for nid,n in points.items():
            equal(f["dependencyMap"][nid],{k:n[k] for k in ("opcode","accesses","effects","errors","halts","origin","dependencies")},
                  "MachineDependency",base+"/"+nid)
            b,at=starts[nid]; anchors+=1
            if n["opcode"].startswith(("u8.","u32.")):
                probes+=sample(n,p,blocks,b,at,base+"/"+nid)
    try:
        check_mir(m,o,100000,decode=False)
    except Exception as exc:
        raise reported(exc,"W4") from exc
    return {"stackSlots":slots,"anchors":anchors,"bitVectorExecutions":probes,
            "independent":["physical frame ranges and allocation collisions","SysV argument and result channels","ISA arithmetic sample evaluation",
                           "operation/branch/provenance linkage and retained dependencies"],
            "supplemental":"W4 structural and transfer validator; W6 bit-vector arithmetic is sampled, detailed instruction templates are W4 checks"}


def check(stage,packages,files,manifest):
    try:
        if stage=="frontend":
            raw=files.get("sources.json")
            if raw is None:raise Issue("MissingSourceClosure","sources.json","Unknown")
            equal(raw==wire(packages),True,"CanonicalClosureBytes","/sources.json")
            source=Source(packages,manifest,full=True)
            equal(sha(raw),manifest["sourceHash"],"SourceClosureHash","/sourceHash")
            return {"projects":len(packages),"modules":len(source.modules),"definitions":len(source.defs),
                    "independent":["canonical order, W0 schema, project/module record hashes, registry, roots, revisions",
                                   "import/export bindings, interface fingerprints, value/control references and ports"]}
        if stage=="sir":
            return sir_checks(read(files,"sir",manifest),Source(packages,manifest))
        if stage=="oir":
            return oir_checks(read(files,"oir",manifest),read(files,"sir",manifest))
        if stage=="mir":
            return mir_checks(read(files,"mir",manifest),read(files,"oir",manifest))
        raise Issue("StageUnavailable",stage,"Unknown")
    except Issue:
        raise
    except (MemoryError,RecursionError) as exc:
        raise Issue("ResourceLimit",stage,"Unknown") from exc
    except (ValueError,OverflowError,UnicodeError,KeyError,TypeError,AttributeError,IndexError,StopIteration) as exc:
        raise Issue("MalformedIR",{"stage":stage,"error":str(exc)}) from exc

