"""Semantic compiler. Its only source is the immutable public W1 Result."""
from w1.frontend import Result
from w1.wire import Failure, Where, LIMIT, bound_tokens
from .artifact import DEFAULT_BUDGET, FORMAT, STACK_LIMIT, SemanticResult, bytes_of, sir_hash, source_origin
from . import effects, flow, memory
from .typing_core import Types


def input_model(result):
    if not isinstance(result,Result):
        raise Failure("SnapshotMismatch","type",Where(),"expected a W1 Result")
    model=result.model()
    if (model["status"]!="StructurallyValid" or model["revision"]!=result.revision or
            model["root"]!=result.root or model["project"]!=result.project):
        raise Failure("SnapshotMismatch","type",Where(),"inconsistent pinned W1 handle")
    return model


def _candidate(result,*,budget=DEFAULT_BUDGET):
    model=input_model(result)
    context=Where(revision=result.revision)
    if type(budget) is not int or budget<=0:
        raise Failure("ResourceLimit","type",context,"positive semantic work budget",1,budget)
    types=Types(model)
    flows={}; typing={}
    unit_count=0
    for key,d in sorted(types.functions.items()):
        body=d["body"]
        unit_count+=1+sum(2+len(b["operations"]) for b in body["blocks"])
        if unit_count>budget:
            raise Failure("ResourceLimit","type",types.contexts[key],"number of declarations and program points",budget,unit_count)
        flows[key]=flow.analyze(body,types.contexts[key],budget=budget)
        typing[key]=types.function(key)
    dependency_order=effects.callee_first(typing,types.contexts)
    origins={(o["project"],o["module"],o["definition"]):o for o in model["originMap"]}
    summaries={}; entry_requirements={}; functions={}; accumulated=0
    for key in dependency_order:
        d=types.functions[key]; graph=flows[key]; revision=origins[key]["revision"]
        typed=typing[key]
        mem=memory.analyze(types,key,typed,graph,budget=budget,requirements=entry_requirements)
        entry_requirements[key]=mem["requiredInitializedParameters"]
        summary,labels,halts=effects.describe(types,key,typed,graph,mem,summaries)
        summaries[key]=summary
        local_bytes=types.frames[key]
        path_bytes=local_bytes+max((functions[tuple(t)]["stack"]["pathBytes"] for t in summary["callees"]),default=0)
        if path_bytes>STACK_LIMIT:
            raise Failure("LayoutLimit","type",types.contexts[key],"explicit stack places along a direct call chain",STACK_LIMIT,path_bytes)
        blocks=[]
        for b in d["body"]["blocks"]:
            rows=[]
            for n in flow.positions(b):
                ident=n["id"]
                rows.append({**n,**typed[ident],"effects":labels[ident],"halts":halts[ident],
                             "memory":mem["nodes"].get(ident),"origin":source_origin(revision,key,b["id"],n)})
            params=[{**p,"type":types.normalize(key,p["type"])} for p in b["parameters"]]
            blocks.append({"id":b["id"],"parameters":params,"operations":rows[:-1],"terminator":rows[-1]})
        fn={"id":list(key),"signature":types.signatures[key],"entry":graph["entry"],"blocks":blocks,
            "stack":{"localBytes":local_bytes,"pathBytes":path_bytes},"flow":graph,"memory":{k:v for k,v in mem.items() if k!="nodes"},"effects":summary}
        accumulated+=len(bytes_of(fn))
        if accumulated>LIMIT["maxClosureBytes"]:
            raise Failure("ResourceLimit","type",context,"SIR output byte budget",LIMIT["maxClosureBytes"],accumulated)
        functions[key]=fn
    sir={"format":FORMAT,"revision":result.revision,"root":result.root,"project":result.project,
         "modules":model["resolvedModules"],"types":types.environment,"originMap":model["originMap"],
         "projects":[{"input":p["project"],"revision":p["revisionID"],"root":p["revision"]["root"]} for p in model["packages"]],
         "importGraph":model["importGraph"],"exportIndex":model["exportIndex"],
         "languageProfile":model["languageProfile"],"schemaVersions":model["schemaVersions"],"targetProfile":model["targetProfile"],
         "functions":[functions[k] for k in sorted(functions)],"diagnostics":[],"validationStatus":"Accepted"}
    sir["sirHash"]=sir_hash(sir)
    if len(bytes_of(sir))>LIMIT["maxClosureBytes"]:
        raise Failure("ResourceLimit","type",context,"SIR output exceeds closure budget")
    return sir


def compile_result(result,*,budget=DEFAULT_BUDGET):
    from .validator import validate_sir
    sir=_candidate(result,budget=budget)
    verdict=validate_sir(sir,result,budget=budget)
    if verdict["status"]!="Accepted":
        d=verdict["diagnostic"]
        raise Failure(d["code"],"validation",Where(result.revision,d["module"],d["definition"],d["node"],d["field"] or ""),
                      d["rule"],d["expected"],d["actual"])
    payload=bytes_of(sir)
    # A successful handoff must also fit the public SIR file reader's nesting and collection limits.
    bound_tokens(payload,Where(revision=result.revision))
    return SemanticResult(result.revision,result.root,sir["sirHash"],payload)
