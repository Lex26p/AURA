"""Core0 public effect projection and finite direct-call closure."""
from graphlib import CycleError, TopologicalSorter

from w1.wire import Failure
from .artifact import effect_set, effect_list, instantiated
from .flow import positions


def callee_first(judgements,contexts):
    graph={k:sorted({tuple(j["callee"]) for j in nodes.values() if j.get("callee")})
           for k,nodes in sorted(judgements.items())}
    try:
        return list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        cycle=exc.args[1]
        raise Failure("Recursion","type",contexts[cycle[0]],"Core0 direct-call graph is acyclic",
                      "acyclic",[list(k) for k in cycle]) from exc


def boundary_effects(signature,node,judgement,memory):
    contents=instantiated(effect_set(signature["effects"]),node,judgement)
    if not memory.get("privateFormals"): return contents
    formals=set(memory["privateFormals"])
    narrowed=[effect for effect in signature["effects"] if effect.get("region") not in formals]
    return instantiated(effect_set(narrowed),node,judgement)


def describe(types,key,typed,flow,memory,completed):
    direct=set(); inherited=set(); errors=set(); callees=set(); halts=set()
    labels={}; stop_at={}
    upper=effect_set(types.signatures[key]["effects"])
    for b in types.functions[key]["body"]["blocks"]:
        for n in positions(b):
            ident=n["id"]; judgement=typed[ident]
            state=memory["nodes"].get(ident,{})
            local=effect_set(state.get("effects",[]))
            reaches=ident in memory["nodes"]
            nested=set()
            stopped=set()
            if n["op"]=="port.emit034": stopped.add(74)
            targets=judgement.get("callee")
            if targets:
                tgt=tuple(targets)
                nested=boundary_effects(types.signatures[tgt],n,judgement,state)
                stopped.update(completed[tgt]["halts"])
                if reaches and stopped and state.get("activeLocalLoans") and "releaseLocalLoans" in types.signatures[key]["ensures"]:
                    raise Failure("EffectMismatch","type",types.where(key,ident),
                                  "callee may halt while caller promises releaseLocalLoans",[],state["activeLocalLoans"])
                if reaches:
                    callees.add(tgt)
                    errors.update(completed[tgt]["errors"])
            labels[ident]=effect_list(local|nested)
            stop_at[ident]=sorted(stopped)
            if reaches:
                direct.update(local); inherited.update(nested)
                errors.update(judgement["errors"])
                halts.update(stopped)
                missing=(local|nested)-upper
                if missing:
                    kind,arg=min(missing)
                    code="MissingRead" if kind=="Read" else "EffectMismatch"
                    raise Failure(code,"type",types.contexts[key].at("blocks",b["id"],node=ident),
                                  "reachable effects must fit declared contract (including substituted callees)",
                                  effect_list(upper),effect_list(missing))
    return ({"direct":effect_list(direct),"transitive":effect_list(inherited),"total":effect_list(direct|inherited),
             "regions":effect_list({e for e in direct|inherited if e[0] in ("Read","Write")}),
             "errors":sorted(errors),"halts":sorted(halts),"callees":[list(t) for t in sorted(callees)]},labels,stop_at)
