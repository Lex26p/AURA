"""Independent validation against a caller-selected W1 result. Never invokes the builder."""
from graphlib import CycleError, TopologicalSorter

from w1.frontend import Result
from w1.wire import Failure, Where, OPS, FORMS
from .artifact import DEFAULT_BUDGET, FORMAT, STACK_LIMIT, bytes_of, effect_list, effect_set, sir_hash, source_origin
from . import flow, memory
from .certificates import check_memory
from .typing_core import Types


def same(actual,expected,ctx,rule,code="InvalidSIR"):
    # bool and integer are distinct in both Core0 and the proof records.
    if bytes_of(actual)!=bytes_of(expected):
        raise Failure(code,"validation",ctx,rule,expected,actual)


def unique(rows,selector,ctx):
    found={}
    for row in rows:
        key=selector(row)
        if key in found:
            raise Failure("InvalidSIR","validation",ctx,"duplicate SIR identity",None,key)
        found[key]=row
    return found


def envelope(sir,ctx,budget):
    keys={"format","revision","root","project","modules","types","functions","originMap","languageProfile",
          "schemaVersions","targetProfile","diagnostics","validationStatus","sirHash","projects","importGraph","exportIndex"}
    same(sorted(sir),sorted(keys),ctx,"SIR/1 fields")
    same(sir["format"],FORMAT,ctx,"supported SIR format")
    same(sir["validationStatus"],"Accepted",ctx,"candidate for verified SIR")
    same(sir["diagnostics"],[],ctx,"successful semantic product")
    count=0
    if len(sir["functions"])>budget:
        raise Failure("ResourceLimit","validation",ctx,"function index budget")
    functions=unique(sir["functions"],lambda x:tuple(x["id"]),ctx)
    for key,fn in functions.items():
        if len(key)!=3: raise ValueError("qualified function identity")
        here=ctx.at(module=key[1],definition=key[2])
        if len(fn["blocks"])+len(fn["memory"]["states"])>budget:
            raise Failure("ResourceLimit","validation",here,"control-flow and state certificate budget")
        blocks=unique(fn["blocks"],lambda b:b["id"],here)
        if fn["entry"] not in blocks: raise ValueError("invalid SIR entry")
        seen=set()
        for block,b in blocks.items():
            for n in flow.positions(b):
                count+=1
                if count>budget: raise Failure("ResourceLimit","validation",here,"SIR node validation budget")
                loc=here.at("blocks",block,node=n["id"])
                if n["id"] in seen: raise Failure("InvalidSIR","validation",loc,"duplicate NodeID")
                seen.add(n["id"])
                op=OPS.get(n["op"])
                if op is None or op["version"]!=n["version"]: raise ValueError("invalid opcode/version")
                same(op["terminator"],n is b["terminator"],loc,"SIR terminator position")
                if op["terminator"]:
                    same(n["type"],None,loc,"terminator has no output slot")
                    if any(e["target"] not in blocks for e in flow.edges(n)): raise ValueError("dangling SIR edge")
                elif n["type"] is None: raise ValueError("untyped SIR value")
                if n["op"].startswith(("u8.","u32.")):
                    same([a["type"] for a in n["operands"]],op["inputs"],loc,"numeric operand widths")
                    same([a["value"] for a in n["operands"]],n["args"],loc,"numeric operand identity")
                    result=op["result"]
                    same(n["type"],{"result":result} if result in FORMS else result,loc,"numeric result width and error form")
                    same(n["errors"],op["errors"],loc,"checked numeric errors remain observable")
                o=n["origin"]
                same(o,source_origin(o["revision"],key,block,n),loc,"origin agrees with semantic node","InvalidOrigin")
        check_memory(fn,here)
    return functions


def check(sir,source,budget):
    ctx=Where()
    if type(budget) is not int or budget<=0: raise Failure("ResourceLimit","validation",ctx,"positive validator budget")
    if not isinstance(sir,dict): raise ValueError("SIR must be an object")
    if source is not None:
        if not isinstance(source,Result): raise Failure("SnapshotMismatch","validation",ctx,"trusted W1 result required")
        ctx=Where(revision=source.revision)
        for k,v in (("revision",source.revision),("root",source.root),("project",source.project)):
            same(sir.get(k),v,ctx.at(k),"caller-selected W1 input","SnapshotMismatch")
    functions=envelope(sir,ctx,budget)
    same(sir["sirHash"],sir_hash(sir),ctx.at("sirHash"),"SIR/1 domain digest")
    if source is None:
        raise Failure("InvalidEvidence","validation",ctx,"independently pinned source unavailable")
    model=source.model()
    for k in ("revision","root","project"):
        same(model.get(k),getattr(source,k),ctx.at(k),"public W1 result header and payload","SnapshotMismatch")
    same(model.get("status"),"StructurallyValid",ctx,"accepted W1 structural input","SnapshotMismatch")
    main=next((p for p in model["packages"] if p["revisionID"]==source.revision),None)
    if main is None or main["project"]["id"]!=source.project or main["revision"]["root"]!=source.root:
        raise Failure("SnapshotMismatch","validation",ctx,"selected source package matches external pin")
    kernel=Types(model)
    same(sir["types"],kernel.environment,ctx,"declaration environment")
    same(sir["projects"],[{"input":p["project"],"revision":p["revisionID"],"root":p["revision"]["root"]}
                          for p in model["packages"]],ctx,"all selected projects and observed ports")
    for k in ("schemaVersions","targetProfile","languageProfile","originMap","importGraph","exportIndex"):
        same(sir[k],model[k],ctx.at(k),"W1 input facts","InvalidOrigin" if k=="originMap" else "InvalidSIR")
    same(sir["modules"],model["resolvedModules"],ctx,"module closure")
    same([list(k) for k in functions],[list(k) for k in sorted(kernel.functions)],ctx,"all and only source functions")
    revisions={p["project"]["id"]:p["revisionID"] for p in model["packages"]}
    graph={}; pending={}; plans={}; entry_requirements={}
    for key in functions:
        body=kernel.functions[key]["body"]
        cfg=flow.analyze(body,kernel.contexts[key],budget=budget)
        judgements=kernel.function(key)
        graph[key]={tuple(j["callee"]) for j in judgements.values() if j.get("callee")}
        plans[key]=(cfg,judgements)
    try:
        verification_order=tuple(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        raise Failure("InvalidSIR","validation",ctx,"cyclic direct calls") from exc
    for key in verification_order:
        loc=kernel.contexts[key]; fn=functions[key]
        body=kernel.functions[key]["body"]
        cfg,judgements=plans[key]
        cert=memory.analyze(kernel,key,judgements,cfg,budget=budget,requirements=entry_requirements)
        entry_requirements[key]=cert["requiredInitializedParameters"]
        same(sorted(fn),sorted(("id","signature","entry","blocks","flow","memory","effects","stack")),loc,"closed function schema")
        same(fn["signature"],kernel.signatures[key],loc,"verified function signature")
        same(fn["entry"],body["entry"],loc,"pinned entry")
        same(fn["flow"],cfg,loc,"dominance, predecessors and reachable blocks")
        same(fn["memory"],{k:v for k,v in cert.items() if k!="nodes"},loc,"dataflow solution at every block boundary")
        same([b["id"] for b in fn["blocks"]],[b["id"] for b in body["blocks"]],loc,"source block coverage")
        pending[key]=[]
        for b,original in zip(fn["blocks"],body["blocks"],strict=True):
            same(sorted(b),sorted(("id","parameters","operations","terminator")),loc,"closed block schema")
            params=[dict(p,type=kernel.normalize(key,p["type"])) for p in original["parameters"]]
            same(b["parameters"],params,loc,"block argument types")
            same(len(b["operations"]),len(original["operations"]),loc,"all source operations retained in order")
            for n,src in zip(flow.positions(b),flow.positions(original),strict=True):
                at=loc.at("blocks",b["id"],node=src["id"])
                ident=src["id"]; j=judgements[ident]; state=cert["nodes"].get(ident)
                same(n["origin"],source_origin(revisions[key[0]],key,b["id"],src),at,"source occurrence and revision","InvalidOrigin")
                same(sorted(n),sorted(set(src)|set(j)|{"effects","halts","origin","memory"}),at,"closed semantic node")
                same({k:n[k] for k in src},src,at,"pinned operands, version, order and identity")
                same({k:n[k] for k in j},j,at,"independent per-op type/operand/result/error judgement")
                same(n["memory"],state,at,"verified loan, ownership and initialization transfer")
                pending[key].append((src,n,j,state,at))
    checked={}; stack_sizes={}
    for key in verification_order:
        fn=functions[key]; direct=set(); indirect=set(); errors=set(); calls=set(); halts=set()
        for src,n,j,state,at in pending[key]:
            local=effect_set((state or {}).get("effects",[]))
            upper=set()
            stops={74} if src["op"]=="port.emit034" else set()
            if j.get("callee"):
                target=tuple(j["callee"]); sub=checked[target]
                bound={r["formal"]:r["actual"] for r in src["args"][1]}
                bound.update(j.get("regionMap",{}))
                for e in kernel.signatures[target]["effects"]:
                    if "region" in e:
                        formal=e["region"]
                        if formal in (state or {}).get("privateFormals",[]): continue
                        actual=bound[formal]
                        if not actual.startswith("@"): upper.add((e["kind"],actual))
                    else: upper.add((e["kind"],e["port"]))
                stops.update(sub["halts"])
                if state is not None and stops and state.get("activeLocalLoans") and "releaseLocalLoans" in kernel.signatures[key]["ensures"]:
                    raise Failure("InvalidSIR","validation",at,"abrupt exit violates guaranteed release of local loans")
                if state is not None:
                    calls.add(target); errors.update(sub["errors"])
            same(n["effects"],effect_list(local|upper),at,"local and substituted call effects")
            same(n["halts"],sorted(stops),at,"observable halting outcomes")
            if state is not None:
                direct.update(local); indirect.update(upper); errors.update(j["errors"]); halts.update(stops)
        total=direct|indirect
        if not total<=effect_set(kernel.signatures[key]["effects"]):
            raise Failure("InvalidSIR","validation",kernel.contexts[key],"public contract violated by certified effects")
        expected={"direct":effect_list(direct),"transitive":effect_list(indirect),"total":effect_list(total),
                  "regions":effect_list({e for e in total if e[0] in ("Read","Write")}),
                  "errors":sorted(errors),"halts":sorted(halts),"callees":[list(k) for k in sorted(calls)]}
        same(fn["effects"],expected,kernel.contexts[key],"summary over reachable operations and verified callees")
        local=kernel.frames[key]
        path_size=local+max((stack_sizes[k] for k in calls),default=0)
        if path_size>STACK_LIMIT: raise Failure("InvalidSIR","validation",kernel.contexts[key],"explicit stack exceeds target")
        same(fn["stack"],{"localBytes":local,"pathBytes":path_size},kernel.contexts[key],"abstract stack cost")
        stack_sizes[key]=path_size
        checked[key]=expected



def validate_sir(sir,source=None,*,budget=DEFAULT_BUDGET):
    try:
        check(sir,source,budget)
        return {"status":"Accepted","revision":sir["revision"],"root":sir["root"],"sirHash":sir["sirHash"]}
    except Failure as exc:
        report=exc.report()
        if exc.item["code"] in ("ResourceLimit","InvalidEvidence"): report["status"]="Unknown"
        return report
    except (KeyError,IndexError,TypeError,ValueError,OverflowError,AttributeError) as exc:
        return Failure("InvalidSIR","validation",Where(),"invalid SIR structure",None,str(exc)).report()
    except RecursionError:
        report=Failure("ResourceLimit","validation",Where(),"SIR nesting budget").report()
        report["status"]="Unknown"
        return report
