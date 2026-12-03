"""Follow refinements of a provider's tagged result across branches and abrupt exits."""
from data_ownership import is_place, overlaps, place_path
from structured_semantic import demand


def check_pending(program, body, observe=None):
    def copy(state):
        return state[0].copy(),state[1].copy()

    def forget(state,arg):
        if not is_place(arg):
            return
        path=place_path(arg)
        spent,results=state
        spent.difference_update(p for p in list(spent) if overlaps(p,path))
        for place,basis in list(results.items()):
            if overlaps(place,path) or overlaps(basis,path):
                del results[place]

    def expression(expr,state):
        if not isinstance(expr,list) or not expr:
            return None
        op,*args=expr
        if not isinstance(op,str):
            return None
        for arg in args:
            expression(arg,state)
        if op in ("region.retry","region.park"):
            ticket=place_path(args[0])
            demand(ticket not in state[0],"PendingReleaseConsumed",args[0])
            if observe is not None:
                observe(expr,{"ticket":list(ticket),"atEntry":"not-known-consumed",
                              "consumedOn":["Ok","Consumed"]})
            return ticket
        if op in ("region.close","region.collect"):
            forget(state,args[-1])
            if observe is not None:
                observe(expr,{"ticket":list(place_path(args[-1])),"atExit":"provider-defined"})
        if op in ("call","apply") and args[0] in program.funcs:
            actual=args[3:] if op=="apply" else args[1:]
            for arg,p in zip(actual,program.function(args[0])["params"]):
                if len(p)==3:
                    forget(state,arg)
        return None

    def refine(cond,truth,state):
        if isinstance(cond,list) and cond:
            if cond[0]=="not":
                refine(cond[1],not truth,state)
            elif truth and cond[0]=="and" or not truth and cond[0]=="or":
                refine(cond[1],truth,state)
                refine(cond[2],truth,state)
            elif truth and cond[0]=="is" and cond[2] in ("Ok","Consumed"):
                source=cond[1]
                if is_place(source):
                    basis=state[1].get(place_path(source))
                elif isinstance(source,list) and source[0] in ("region.retry","region.park"):
                    basis=place_path(source[1])
                else:
                    basis=None
                if basis is not None:
                    state[0].add(basis)

    def merge(paths):
        live=[s for s in paths if s is not None]
        if not live:
            return None
        spent,results=copy(live[0])
        for other,bindings in live[1:]:
            spent.intersection_update(other)
            results={k:v for k,v in results.items() if bindings.get(k)==v}
        return spent,results

    def walk(rows,state):
        for op,*args in rows:
            if state is None:
                break
            if op=="if":
                cond,yes,no=args
                expression(cond,state)
                left,right=copy(state),copy(state)
                refine(cond,True,left)
                refine(cond,False,right)
                state=merge([walk(yes,left),walk(no,right)])
            elif op=="match":
                branches=[]
                for tag,arm in args[1]:
                    s=copy(state)
                    refine(["is",args[0],tag],True,s)
                    branches.append(walk(arm,s))
                state=merge(branches)
            elif op=="while":
                expression(args[0],state)
                inner=copy(state)
                refine(args[0],True,inner)
                state=merge([state,walk(args[1],inner)])
            elif op in ("with.loan","with.elem","with.slice"):
                for arg in args[:-1]:
                    expression(arg,state)
                state=walk(args[-1],state)
            elif op=="try.push":
                state=merge([walk(args[-2],copy(state)),walk(args[-1],copy(state))])
            elif op=="set":
                basis=expression(args[1],state)
                forget(state,args[0])
                if basis is not None:
                    state[1][place_path(args[0])]=basis
            else:
                for arg in args:
                    expression(arg,state)
                if op=="return":
                    state=None
        return state

    walk(body,(set(),{}))
