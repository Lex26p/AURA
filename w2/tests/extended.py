"""Path-specific memory, revision binding and CLI status regressions."""
from dataclasses import replace
import json
import subprocess
import sys

from w1 import frontend
from w1.testdata import publish, reseal_snapshot
from w1.wire import ROOT, cj1
from w2.semantic import compile_result
from w2.validator import validate_sir
import assertions as check
import programs as pg


def array_initialization(mode):
    typ = {"array":1, "element":"U8"}
    ops = [pg.n("place","stack.place",typ)]
    positive = mode == "success"
    ok = "test" if positive else "done"
    bounds = "done" if positive else "test"
    update = pg.n("set","array.write",pg.v("place"),pg.p("index"),{"u8":7},pg.edge(ok),pg.edge(bounds))
    test = pg.block("test",[pg.n("snap","ref.load",pg.v("place"))],pg.unit("finish"))
    return pg.one("arrayInit",[pg.fn("run",[pg.param("index","U32")],"Unit",[
        pg.block("entry",ops,update),test,pg.block("done",[],pg.unit())])])


def repeated_borrow():
    ops = [pg.n("cell","stack.place","U8"),pg.n("init","ref.store",pg.v("cell"),{"u8":1}),
           pg.n("old","borrow.read",pg.v("cell")),pg.n("alias","copy",pg.v("old")),
           pg.n("end","borrow.end",pg.v("old")),pg.n("fresh","borrow.read",pg.v("cell")),
           pg.n("invalid","ref.load",pg.v("alias"))]
    return pg.one("oldCapability",[pg.linear("run",[],"Unit",ops,pg.unit())])


def zero_iterations():
    begin = pg.block("entry",[pg.n("slot","stack.place","U8")],pg.br("start","test"))
    test = pg.block("test",[],pg.n("choose","condbr",pg.p("flag"),pg.edge("body"),pg.edge("out")))
    body = pg.block("body",[pg.n("init","ref.store",pg.v("slot"),{"u8":1})],pg.br("again","test"))
    end = pg.block("out",[pg.n("read","ref.load",pg.v("slot"))],pg.ret(pg.v("read")))
    return pg.one("zeroTrips",[pg.fn("run",[pg.param("flag","Bool")],"U8",[begin,test,body,end])])


def external_pin(inputs):
    app, sensor = pg.chain()["modules"]
    provider = pg.package("provider",[sensor],owner="sensor",entry="touch")
    route = app["imports"][0]
    route.update(interface=cj1.digest("interface",cj1.public_view(sensor,"api","provider")),dependency="sensorLib")
    consumer = pg.package("client",[app])
    consumer["snapshot"]["locks"] = [{"dependency":"sensorLib","project":"provider","module":"sensor",
        "slot":route["slot"],"view":"api","interface":route["interface"],"revision":provider["revisionID"]}]
    reseal_snapshot(consumer)
    store = inputs.folder/"pin"
    store.mkdir()
    publish(store,provider)
    publish(store,consumer,generation=2)
    source = frontend.load(store,revision=consumer["revisionID"])
    # Replace mutable HEAD before any semantic call. Both projects remain available in W1 bytes.
    replaced = pg.branch()
    publish(store,replaced,generation=3)
    result = compile_result(source)
    sir = result.model()
    seen = {n["origin"]["project"]:n["origin"]["revision"] for f in sir["functions"] for n in check.nodes(f)}
    check.expect(seen == {"provider":provider["revisionID"],"client":consumer["revisionID"]},
                 "owner-specific RevisionID from packed lock graph",seen)
    call = next(n for n in check.nodes(check.functions(sir)["relay"]) if n["op"]=="call")
    check.expect(call["callee"]==["provider","sensor","touch"],"resolved foreign-project function",call["callee"])
    check.expect(sir["revision"]==source.revision and sir["root"]==source.root,"original selector pin")
    check.expect(validate_sir(sir,source)["status"]=="Accepted","pinned foreign graph validation")
    return {"pinned":seen,"changedHead":replaced["revisionID"],"sirHash":result.sir_hash}


def forged_handle(inputs):
    source,_,sir = inputs.build("branch")
    fake="sha256:"+"a"*64
    forged=replace(source,root=fake)
    artifact=dict(sir,root=fake)
    artifact["sirHash"]=check.seal_hash(artifact)
    return check.diag(validate_sir(artifact,forged),"Rejected","SnapshotMismatch")


def tamper_control(inputs, kind):
    source,result,_=inputs.build("branch")
    artifact=result.model()
    fun=check.functions(artifact)["run"]
    branch=next(n for n in check.nodes(fun) if n["op"]=="condbr")
    if kind=="edge":
        branch["args"][1]["target"]="missing"
    elif kind=="state-value":
        state=next(iter(fun["memory"]["states"].values()))
        state["reachingWrites"]["forged"]=["ghost"]
    elif kind=="missing-incoming":
        fun["memory"]["blocks"]["merge"]["in"]=[]
    elif kind=="state-chain":
        branch["memory"]["after"]=[]
    artifact["sirHash"]=check.seal_hash(artifact)
    return check.diag(validate_sir(artifact,source),"Rejected","InvalidSIR")


def cli_refusals(inputs):
    path,source=inputs.source(pg.branch("one"))
    valid,artifact,_=inputs.build("branch")
    f=inputs.folder/"pinned.sir"
    f.write_bytes(artifact.export_result())
    cases=[
        (["semantic","check",path,"--revision",source.revision],1,"Rejected","Uninitialized"),
        (["sir","validate",f],2,"Unknown","InvalidEvidence"),
        (["sir","validate",f,"--source",path,"--revision",source.revision],1,"Rejected","SnapshotMismatch"),
        (["semantic","check",ROOT/"w2/examples/branch.cj1","--revision",valid.revision,"--budget","0"],
         2,"Unknown","ResourceLimit")]
    rows=[]
    for args,code,status,diagnostic in cases:
        messages=[]
        for _ in range(2):
            proc=subprocess.run([sys.executable,"-B",str(ROOT/"w2/aura.py"),*map(str,args)],
                                cwd=ROOT,capture_output=True,timeout=120)
            check.expect(proc.returncode==code,"CLI status exit code",[proc.returncode,proc.stdout,proc.stderr])
            report=json.loads(proc.stdout or proc.stderr)
            check.diag(report,status,diagnostic)
            messages.append(report)
        check.expect(messages[0]==messages[1],"repeatable CLI error",messages)
        rows.append({"family":args[0],"action":args[1],"exitCode":code,"output":messages[0]})
    return rows


def aliased_edge():
    t=pg.ref("write","r")
    start=pg.block("entry",[],pg.br("route","join",pg.p("right"),pg.p("right")))
    dest=pg.block("join",[],pg.unit(),[pg.param("a",t),pg.param("b",t)])
    return pg.one("aliasEdge",[pg.fn("run",[pg.param("right",t)],"Unit",[start,dest],regions=["r"])])


def stack_path(count):
    defs=[]
    for i in range(count):
        ops=[pg.n("local","stack.place",{"array":1048576,"element":"U8"})]
        if i+1<count:
            ops.append(pg.call("deeper","callee"+str(i+1)))
        defs.append(pg.linear("run" if i==0 else "callee"+str(i),[],"Unit",ops,pg.unit()))
    return pg.one("stackPath",defs)


def write_parameter_caller(probe, *, read_back=False, partial=False):
    reference = pg.ref("write", "foreign")
    if probe:
        work = [pg.n("peek", "borrow.read", pg.p("destination")),
                pg.n("endPeek", "borrow.end", pg.v("peek"))]
        effects = []
    else:
        work = [pg.n("write", "ref.store", pg.p("destination"), {"u8": 19})]
        effects = [pg.eff("Write", "foreign")]
    helper = pg.linear("helper", [pg.param("destination", reference)], "Unit", work, pg.unit(),
                       regions=["foreign"], effects=effects)
    declarations = [helper]
    if partial:
        pair = pg.record("pair", [pg.param("ready", "U8"), pg.param("pending", "U8")])
        declarations.append(pair)
        ops = [pg.n("whole", "stack.place", pg.nom("pair")),
               pg.n("target", "record.field", pg.v("whole"), "ready"),
               pg.n("seedField", "ref.store", pg.v("target"), {"u8": 3})]
    else:
        ops = [pg.n("target", "stack.place", "U8")]
    ops += [pg.n("exclusive", "borrow.write", pg.v("target")),
            pg.call("invoke", "helper", pg.v("exclusive"), regions=[("foreign","private")]),
            pg.n("close", "borrow.end", pg.v("exclusive"))]
    if read_back:
        ops.append(pg.n("readBack", "ref.load", pg.v("target")))
    declarations.append(pg.linear("run", [], "Unit", ops, pg.unit(), regions=["private"]))
    return pg.one("initPreconditions", declarations)


def call_precondition(inputs, *, probe, partial=False):
    _, source = inputs.source(write_parameter_caller(probe, partial=partial))
    result = compile_result(source)
    sir = result.model()
    verdict = validate_sir(sir, source)
    check.expect(verdict["status"] == "Accepted", "independent inferred precondition validation", verdict)
    functions = check.functions(sir)
    memory = functions["helper"]["memory"]
    expected = ["destination"] if probe else []
    check.expect(memory["requiredInitializedParameters"] == expected, "callee initialization precondition", memory)
    expected_effects = [] if probe else [pg.eff("Write","foreign")]
    check.expect(functions["helper"]["effects"]["total"] == expected_effects, "callee effect contract", functions["helper"]["effects"])
    check.expect(functions["run"]["memory"]["requiredInitializedParameters"] == [], "local caller has no external parameters")
    return {"requiredInitializedParameters":expected,"effects":expected_effects,"sirHash":result.sir_hash}


def invalid_call_precondition(inputs, *, probe):
    evidence = inputs.reject(write_parameter_caller(probe, read_back=not probe), "Uninitialized")
    expected_node = "invoke" if probe else "readBack"
    check.expect(evidence["diagnostic"]["node"] == expected_node, "precise failed initialization obligation", evidence)
    return evidence


def versions(inputs):
    fun=check.functions(inputs.build("relay")[2])["touch"]
    points={n["id"]:n["memory"]["reads"] for n in check.nodes(fun) if n["op"]=="ref.load"}
    old, new = points["before"][0],points["after"][0]
    check.expect(old["place"]["region"]==new["place"]["region"]=="storage","same foreign region",points)
    # Distinct reaching-write provenance must reflect the intervening source operation.
    check.expect("update" not in old["reachingWrites"] and "update" in new["reachingWrites"],
                 "distinct reaching-write dependencies",points)
    return points

