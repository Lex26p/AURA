#!/usr/bin/env python3
"""Run the published W2 acceptance matrix from any directory. A failure exits nonzero."""
import argparse
from collections import Counter
from functools import partial
import json
from pathlib import Path
import platform
import random
import sys
import tempfile
import time
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import assertions as check
import programs as prog
import extended
from w1.wire import cj1
from w2.validator import validate_sir

CRITERIA = [
    "Core0 type resolution","Stable nominal identity","All registered operations are typed",
    "Invalid types rejected","Arguments and returns","Checked arithmetic","First failure",
    "Ownership across reachable paths","Borrows across reachable paths","Definite initialization",
    "Call effect propagation","Read and Write rights and effects","Effect contract conformance",
    "Control flow","Automatic SIR construction","SIR semantic facts","Independent SIR validation",
    "Source provenance","Determinism","All positive cases","All negative cases","New programs",
    "W3 semantic handoff","Frozen W0 and W1",
]


def unary(ops, end=None, *, params=(), result="Unit"):
    return prog.one("probe",[prog.linear("run",params,result,ops,end or prog.unit())])


def simple_loop():
    return prog.one("stableLoop",[prog.fn("run",[prog.param("repeat","Bool")],"Unit",[
        prog.block("entry",[],prog.br("enter","test")),
        prog.block("test",[],prog.n("branch","condbr",prog.p("repeat"),prog.edge("test"),prog.edge("exit"))),
        prog.block("exit",[],prog.unit())])])


def unreachable(bad):
    seed = prog.n("place","stack.place","U8")
    store = prog.n("initialize","ref.store",prog.v("place"),{"u8":4})
    dead = prog.block("dead",[store],prog.br("fromDead","exit"))
    init = [] if bad else [prog.n("initLive","ref.store",prog.v("place"),{"u8":7})]
    blocks = [prog.block("entry",[seed,*init],prog.br("direct","exit")),dead,
              prog.block("exit",[prog.n("load","ref.load",prog.v("place"))],prog.ret(prog.v("load")))]
    return prog.one("unreachable",[prog.fn("run",[],"U8",blocks)])


def exit_violation():
    ops = [prog.n("cell","stack.place","U8"),prog.n("init","ref.store",prog.v("cell"),{"u8":4}),
           prog.n("right","borrow.read",prog.v("cell"))]
    term=prog.n("split","condbr",prog.p("flag"),prog.edge("a"),prog.edge("b"))
    a=prog.block("a",[prog.n("endA","borrow.end",prog.v("right"))],prog.unit("exitA"))
    b=prog.block("b",[prog.n("endB","borrow.end",prog.v("right")),
                      prog.n("late","ref.load",prog.v("right"))],prog.unit("exitB"))
    return prog.one("exits",[prog.fn("run",[prog.param("flag","Bool")],"Unit",[prog.block("entry",ops,term),a,b])])


def recursive(mutual):
    main = prog.linear("run",[],"Unit",[prog.call("invoke","other" if mutual else "run")],prog.unit())
    defs = [main]
    if mutual:
        defs.append(prog.linear("other",[],"Unit",[prog.call("again","run")],prog.unit()))
    return prog.one("calls",defs)


def wrong_edge():
    return prog.one("edgeType",[prog.fn("run",[],"U8",[
        prog.block("entry",[],prog.br("out","dest",{"bool":True})),
        prog.block("dest",[],prog.ret(prog.bp("dest","x")),[prog.param("x","U8")])])])


def generated_family(inputs):
    rows=[]
    for seed in (91,352,1769,7919,17041):
        rng=random.Random(seed)
        left,right = rng.sample(range(256),2)
        name=f"method{rng.randrange(1000000)}"
        call=prog.call("deliver",name,prog.v("value"))
        blocks=[prog.block("entry",[],prog.n("split","condbr",prog.p("flag"),prog.edge("left"),prog.edge("right"))),
                prog.block("left",[],prog.br("A","join",{"u8":left})),
                prog.block("right",[],prog.br("B","join",{"u8":right})),
                prog.block("join",[prog.n("value","move",prog.bp("join","choice")),call],
                           prog.ret(prog.v("deliver")),[prog.param("choice","U8")])]
        helper = prog.linear(name,[prog.param("selected","U8")],"U32",
                             [prog.n("expand","u8.widen",prog.p("selected"))],prog.ret(prog.v("expand")))
        funcs = [helper,prog.fn("run",[prog.param("flag","Bool")],"U32",blocks)]
        rng.shuffle(funcs)
        rows.append(inputs.accept(prog.one("generated"+str(seed),funcs)))
    check.expect(len({r["sirHash"] for r in rows})==len(rows),"fresh program hashes")
    return rows


def frozen_positive(inputs):
    rows={}
    for name in ("vertical","numeric","piecewise"):
        pkg=cj1.data(f"fixtures/positive/{name}.json")
        rows[name]=inputs.accept(pkg)
    return rows


def run_suite(folder):
    inputs = check.Inputs(folder)
    rows = []
    def run(name, kind, section, criteria, action):
        start = time.perf_counter()
        ids=list(dict.fromkeys([*criteria,*([20] if kind=="positive" else [21] if kind=="negative" else [])]))
        row={"case":name,"kind":kind,"section":section,"criteria":ids}
        try:
            evidence=action()
        except Exception as exc:
            row.update(status="Rejected",error=str(exc),traceback=traceback.format_exc(limit=5))
            if hasattr(exc,"item"): row["diagnostic"]=exc.item
            print("FAIL",name,str(exc),flush=True)
        else:
            row.update(status="Accepted",evidence=evidence)
        row["ms"]=round(1000*(time.perf_counter()-start),3)
        rows.append(row)
    def ok(name,section,ids,pkg):
        run(name,"positive",section,ids,partial(inputs.accept,pkg))
    def no(name,section,ids,pkg,code,**kwargs):
        run(name,"negative",section,ids,partial(inputs.reject,pkg,code,**kwargs))

    run("sealed-hashes","integration","2",[24],check.baselines)
    run("store-only-callee-on-uninitialized-local","positive","17.2/17.3/17.5",[9,10,12,16],
        partial(extended.call_precondition,inputs,probe=False))
    run("borrow-read-precondition-on-initialized-field","positive","17.2/17.3/17.5",[9,10,12,16],
        partial(extended.call_precondition,inputs,probe=True,partial=True))
    run("borrow-read-precondition-on-fresh-local","negative","17.2/17.3",[9,10],
        partial(extended.invalid_call_precondition,inputs,probe=True))
    run("write-upper-bound-does-not-prove-initialization","negative","17.2/17.5",[10,12],
        partial(extended.invalid_call_precondition,inputs,probe=False))
    no("duplicate-write-capabilities-on-edge","17.3/17.4",[9,14],extended.aliased_edge(),"LoanConflict")
    ok("stack-path-exact-limit","17.7/19",[14,16],extended.stack_path(8))
    no("stack-path-over-limit","17.7/19",[14,16],extended.stack_path(9),"LayoutLimit")
    ok("array-success-initializes-element","17.2/17.4",[8,10,14],extended.array_initialization("success"))
    no("array-bounds-leaves-element-uninitialized","17.2/17.4",[8,10,14],
       extended.array_initialization("bounds"),"Uninitialized")
    no("expired-alias-after-reborrow","17.3",[9],extended.repeated_borrow(),"DeadLoan")
    no("zero-iteration-loop-uninitialized","17.4",[10,14],extended.zero_iterations(),"Uninitialized")
    run("different-reads-after-write","positive","17.3/17.5",[9,12,16],partial(extended.versions,inputs))
    run("locked-external-project-after-head-change","positive","17.5/17.7",[11,17,18,22,23],partial(extended.external_pin,inputs))
    run("rehashed-artifact-and-forged-W1-handle","negative","17.7/18",[17,18,23],partial(extended.forged_handle,inputs))
    for damage in ("edge","state-value","missing-incoming","state-chain"):
        run("tamper-proof-"+damage,"negative","17.7/18",[14,16,17],partial(extended.tamper_control,inputs,damage))
    run("CLI-rejection-and-unknown-exit-codes","negative","15/17.7",[17,19,21],partial(extended.cli_refusals,inputs))
    for name in prog.EXAMPLES:
        run("example-"+name,"positive","17.8",[1,15,16,18,22],partial(check.example,inputs,name))
    run("registered-op-coverage","positive","17.1/17.7",[1,3,16],partial(check.catalog,inputs))
    run("generated-programs","positive","17.8",[5,14,15,22],partial(generated_family,inputs))
    run("accepted-W0-programs","positive","2/17.7",[5,11,15],partial(frozen_positive,inputs))
    run("effect-and-call-facts","positive","17.5/17.7",[11,12,13,16],partial(check.effects,inputs))
    run("piecewise-and-boundaries","positive","17.6",[6,7],partial(check.numeric,inputs))
    run("immutable-handoff","positive","14/17.7",[16,17,23],partial(check.immutable,inputs))

    for tag,mode in (("multiple-shared-loans-and-reborrow","readers"),("loan-loop","loop"),
                     ("several-exits","multiple"),("local-loan-scope-exit","unclosed")):
        ok(tag,"17.2/17.3/17.4",[8,9,14],prog.loans(mode))
    ok("zero-or-more-iterations","17.4",[14],simple_loop())
    ok("unreachable-block","17.4",[10,14],unreachable(False))
    no("unreachable-initialization","17.2/17.4",[8,10,14],unreachable(True),"Uninitialized")
    no("type-mismatch-numeric-width","17.1",[4],unary([prog.n("typed","u32.add.checked",{"u8":9},{"u32":1})]),"TypeMismatch")
    no("invalid-conversion","17.1",[4],unary([prog.n("typed","u8.widen",{"u32":9})]),"TypeMismatch")
    no("nominal-same-layout-invalid-argument","17.1",[2,4,5],prog.aggregates("nominal"),"TypeMismatch")
    no("incorrect-record-field-type","17.1",[4],prog.aggregates("field"),"TypeMismatch")
    no("incorrect-array-element","17.1",[4],prog.arrays("element"),"TypeMismatch")
    no("invalid-return","17.1",[4,5],unary([],prog.ret({"bool":True}),result="U8"),"TypeMismatch")
    no("unknown-nominal-type","17.1/18",[1,4],unary([prog.n("made","stack.place",prog.nom("undeclared"))]),
       "MissingTarget",frontend_only=True)
    no("ambiguous-unannotated-literal","17.1",[4],unary([],prog.ret(1),result="U8"),"Schema",frontend_only=True)
    no("unresolved-result-form","17.1",[4],unary([],result={"result":"UnknownForm"}),"Schema",frontend_only=True)
    no("bad-condition","17.1/17.4",[4,14],prog.one("cond",[prog.fn("run",[],"Unit",[
       prog.block("entry",[],prog.n("test","condbr",{"u8":1},prog.edge("a"),prog.edge("a"))),
       prog.block("a",[],prog.unit())])]),"TypeMismatch")
    no("edge-operand-type","17.4",[4,14],wrong_edge(),"TypeMismatch")
    no("missing-target","17.4",[14],unary([],prog.br("goto","never")),"BadTarget",frontend_only=True)
    no("non-dominating-value","17.4",[14],unary([prog.n("early","copy",prog.v("later")),
       prog.n("later","copy",{"u8":2})]),"InvalidControlFlow")
    no("one-branch-initialization","17.2/17.4",[8,10,14],prog.branch("one"),"Uninitialized")
    no("partial-record-initialization","17.2",[8,10],prog.aggregates("partial"),"Uninitialized")
    no("uninitialized-read","17.2",[10],unary([prog.n("cell","stack.place","Bool"),
       prog.n("early","ref.load",prog.v("cell"))]),"Uninitialized")
    for name,mode in (("use-after-move","reused"),("double-move","double"),("move-one-branch","branch"),
                      ("move-in-loop","loop")):
        no(name,"17.2/17.4",[8,14],prog.ownership(mode),"UseAfterMove")
    for name,mode,code in (("read-write-conflict","readWrite","LoanConflict"),
        ("two-write-conflict","doubleWrite","LoanConflict"),("premature-parent-end","parentEnds","LoanConflict"),
        ("owner-write-during-loan","ownerWrite","LoanConflict"),("move-while-borrowed","moveBorrowed","LoanConflict"),
        ("expired-reference","expired","DeadLoan"),("loan-backedge","loopLeak","LoanConflict"),
        ("loan-on-one-path","branchLoan","LoanConflict")):
        no(name,"17.3/17.4",[8,9,14],prog.loans(mode),code)
    no("one-invalid-exit","17.2/17.3",[8,9],exit_violation(),"DeadLoan")
    no("invalid-lifetime-escaping-ref","17.3",[4,9],
       prog.one("escape",[prog.linear("run",[prog.param("x",prog.ref("read","r"))],
        prog.ref("read","r"),[],prog.ret(prog.p("x")),regions=["r"])]),"TypeMismatch")
    for name,mode,code in (("missing-read","missingRead","MissingRead"),("missing-write","missingWrite","EffectMismatch"),
                           ("missing-transitive-write","missingForward","EffectMismatch")):
        no(name,"17.5",[11,12,13],prog.chain(mode),code)
    no("missing-external-effect","17.5",[13],prog.ports("missing"),"EffectMismatch")
    no("recursion-outside-Core0","17.5",[11],recursive(False),"Recursion")
    no("mutual-recursion-outside-Core0","17.5",[11],recursive(True),"Recursion")
    no("indirect-call-outside-Core0","17.5",[5,11],unary([prog.n("callback","call",{"indirect":"f"},[],[])]),
       "Schema",frontend_only=True)
    no("analysis-budget","17.4/18",[14],simple_loop(),"ResourceLimit",budget=1)

    groups={"InvalidSIR":["operand","value-type","args","effects","summary","memory","borrow","errors","flow",
                          "callee","contract","unsupported","hash"],
            "InvalidOrigin":["origin","index"],"SnapshotMismatch":["root","revision"],
            "InvalidSIR|InvalidOrigin":["duplicate","terminator"]}
    for codes,fields in groups.items():
        for field in fields:
            def tampered(field=field,codes=codes):
                verdict=check.distort(inputs,field,rehash=field!="hash")
                return {"recomputedHash":field!="hash","diagnostic":check.diag(verdict,"Rejected",codes)}
            run("tamper-"+field,"negative","17.7/18",[16,17,18],tampered)
    def unknown_status(absent):
        src,_,sir=inputs.build("branch")
        out=validate_sir(sir,None) if absent else validate_sir(sir,src,budget=0)
        return {"validation":out["status"],"diagnostic":check.diag(out,"Unknown","InvalidEvidence" if absent else "ResourceLimit")}
    run("absent-source-evidence","negative","17.7",[17,23],partial(unknown_status,True))
    run("validator-out-of-budget","negative","17.4/17.7",[14,17],partial(unknown_status,False))
    run("CLI-and-separate-processes","positive","15/17.7",[15,17,19,23],partial(check.cli,inputs))
    run("growing-functions-and-blocks","positive","19",[14,15,22],partial(check.growth_stats,inputs))
    return rows


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--report",type=Path)
    args=parser.parse_args()
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="aura-w2-tests-") as tmp:
        rows=run_suite(tmp)
    matrix=[]
    for ident,label in enumerate(CRITERIA,1):
        cases=[r for r in rows if ident in r["criteria"]]
        status="Unknown" if not cases else "Accepted" if all(r["status"]=="Accepted" for r in cases) else "Rejected"
        matrix.append({"id":ident,"criterion":label,"status":status,"cases":[r["case"] for r in cases]})
    ok=all(r["status"]=="Accepted" for r in rows+matrix)
    data={"status":"Accepted" if ok else "Rejected","platform":platform.platform(),"python":platform.python_version(),
          "distro":platform.freedesktop_os_release().get("PRETTY_NAME") if sys.platform=="linux" else None,
          "counts":dict(Counter(r["status"] for r in rows)),"elapsedSeconds":round(time.perf_counter()-start,3),
          "criteria":matrix,"scenarios":rows}
    if args.report:
        args.report.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:data[k] for k in ("status","counts","elapsedSeconds")}),flush=True)
    return int(not ok)


if __name__=="__main__":
    sys.exit(main())

