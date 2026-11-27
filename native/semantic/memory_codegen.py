"""Publish the memory transfer specification as ordinary, checked Core0 functions.

Only scalar assignments, branches, bounded container iteration and direct calls
are accepted. This helper is used exclusively to construct the canonical source.
"""
import ast


def functions(spec, constants):
    from .common import Fn, key
    declarations = []
    for node in ast.parse(spec).body:
        if not isinstance(node, ast.FunctionDef):
            raise ValueError("memory source expects function declarations")
        f = Fn(node.name, tuple(arg.arg for arg in node.args.args))
        # A read in a loop header must consume the loop-carried value, even
        # when its first assignment appears later in the source-level body.
        assigned = {item.id for item in ast.walk(node)
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}
        for arg in node.args.args:
            if arg.arg in assigned:
                f.set(arg.arg, arg.arg)
        loops = []

        def condition(test, yes, no):
            if isinstance(test, ast.BoolOp):
                for part in test.values[:-1]:
                    step = f.new("check")
                    if isinstance(test.op, ast.And):
                        condition(part,step,no)
                    else:
                        condition(part,yes,step)
                    f.label(step)
                condition(test.values[-1],yes,no)
            elif isinstance(test,ast.UnaryOp) and isinstance(test.op,ast.Not):
                condition(test.operand,no,yes)
            elif isinstance(test,ast.Compare):
                names = {ast.Eq:"eq",ast.NotEq:"ne",ast.Lt:"lt",ast.LtE:"le",ast.Gt:"gt",ast.GtE:"ge"}
                assert len(test.ops)==1
                f.branch(getattr(f,names[type(test.ops[0])])(expr(test.left),expr(test.comparators[0])),yes,no)
            else:
                f.branch(f.ne(expr(test),0),yes,no)

        def expr(node):
            if isinstance(node,ast.Constant):
                return key(node.value) if isinstance(node.value,str) else int(node.value)
            if isinstance(node,ast.Name):
                return constants.get(node.id,node.id)
            if isinstance(node,ast.BinOp):
                names = {ast.Add:"add",ast.Sub:"sub",ast.Mult:"mul"}
                return getattr(f,names[type(node.op)])(expr(node.left),expr(node.right))
            if isinstance(node,ast.Call):
                name = node.func.id
                args = [expr(a) for a in node.args]
                if name == "rd":
                    return f.rd(*args)
                if name == "wr":
                    f.wr(*args)
                    return 0
                if name == "cell":
                    return f.rd(f.add(*args))
                if name == "save":
                    f.wr(f.add(args[0],args[1]),args[2])
                    return 0
                if name == "jObj" or name == "jArr":
                    return f.call(name)
                return f.call(name,*args)
            if isinstance(node,ast.Dict):
                obj = f.call("jObj")
                for k,v in zip(node.keys,node.values):
                    f.call("jPut",obj,expr(k),expr(v))
                return obj
            if isinstance(node,ast.List):
                arr = f.call("jArr")
                for item in node.elts:
                    f.call("jPush",arr,expr(item))
                return arr
            if isinstance(node,(ast.Compare,ast.BoolOp,ast.UnaryOp,ast.IfExp)):
                yes,no,done,value = (f.new(p) for p in ("yes","no","join","choice"))
                conditional = isinstance(node,ast.IfExp)
                condition(node.test if conditional else node,yes,no)
                f.label(yes); f.set(value,expr(node.body) if conditional else 1); f.jump(done)
                f.label(no); f.set(value,expr(node.orelse) if conditional else 0); f.jump(done)
                f.label(done)
                return value
            raise ValueError((f.name,ast.dump(node)))

        def suite(stmts):
            for node in stmts:
                if isinstance(node,ast.Assign):
                    f.set(node.targets[0].id,expr(node.value))
                elif isinstance(node,ast.Expr):
                    expr(node.value)
                elif isinstance(node,ast.Return):
                    f.ret(expr(node.value))
                    return True
                elif isinstance(node,ast.If):
                    yes,no,end = (f.new(p) for p in ("then","else","next"))
                    condition(node.test,yes,no)
                    f.label(yes)
                    first = suite(node.body)
                    if not first: f.jump(end)
                    f.label(no)
                    second = suite(node.orelse)
                    if not second: f.jump(end)
                    if first and second: return True
                    f.label(end)
                elif isinstance(node,(ast.For,ast.While)):
                    head,body,advance,end = (f.new(p) for p in ("scan","item","advance","end"))
                    is_for = isinstance(node,ast.For)
                    if is_for:
                        src,index,n = (f.new(p) for p in ("list","i","limit"))
                        iterator = node.iter.func.id
                        f.set(src,expr(node.iter.args[0]))
                        f.set(n,src if iterator=="range" else f.call("jLen",src))
                        f.set(index,0)
                    f.jump(head); f.label(head)
                    if is_for: f.branch(f.lt(index,n),body,end)
                    else: condition(node.test,body,end)
                    f.label(body)
                    if is_for:
                        op={"values":"jAt","keys":"jKey"}.get(iterator)
                        if not op and iterator!="range": raise ValueError(iterator)
                        f.set(node.target.id,f.call(op,src,index) if op else index)
                    loops.append((advance if is_for else head,end))
                    exits = suite(node.body)
                    loops.pop()
                    if not exits: f.jump(advance if is_for else head)
                    if is_for:
                        f.label(advance)
                        f.set(index,f.add(index,1)); f.jump(head)
                    f.label(end)
                elif isinstance(node,ast.Break):
                    f.jump(loops[-1][1]); return True
                elif isinstance(node,ast.Continue):
                    f.jump(loops[-1][0]); return True
                else: raise ValueError((f.name,ast.dump(node)))
            return False

        if not suite(node.body):
            raise ValueError(f"{f.name}: missing return")
        declarations.append(f.done())
    return declarations
