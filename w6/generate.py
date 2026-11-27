"""Reproduce the bounded W6 corpus, then validate published artifacts independently."""
import argparse
import concurrent.futures
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from time import perf_counter

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
HERE=ROOT/"w6"
from w6.gen_recipes import positive, negative_models, metamorphic, rebuild, VERSION, SEED
from w1.wire import cj1

def equal(a,b,reason):
    if type(a) is not type(b) or a!=b:raise AssertionError(reason+" expected="+repr(b)[:400]+" observed="+repr(a)[:400])

def pin(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()

def put(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data)

def save(path,obj):
    put(path,(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode())

def corpus():
    cases={}
    for i in range(20):
        name="g%02d"%i
        pkg,recipe=positive(i)
        equal(positive(i)[0],pkg,"regeneration from fixed seed")
        cases[name]=(pkg,recipe)
    for k,(pkg,ex,relation) in metamorphic().items():
        cases["meta-"+k]=(pkg,{"transformation":k,"expectedExit":ex,"contract":relation})
    return cases

def produce_one(item):
    from w5.driver import build
    name,pkg=item
    source=HERE/"corpus"/(name+".cj1")
    put(source,cj1.encode(pkg))
    exe=HERE/"artifacts/generated"/name/"program"
    manifest=build(source,exe,keep_intermediates=True,revision=pkg["revisionID"])
    return {"id":name,"buildID":manifest["buildID"],"artifactHash":manifest["artifactHash"]}

def rejection(pkg):
    from w5.driver import build
    from w5.support import Fault
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);source=d/"case.cj1";source.write_bytes(cj1.encode(pkg))
        try:build(source,d/"program",revision=pkg["revisionID"])
        except Fault as err:return {"status":err.status,"code":err.code,"detail":err.detail,"stage":err.stage}
        raise AssertionError("negative source admitted")

def smaller(pkg):
    # Delete declarations, operations, or individual blocks using the same
    # canonical publisher; require the original diagnostic and originating node.
    for mi,module in enumerate(pkg["modules"]):
        for di,fn in enumerate(module["definitions"]):
            if fn["id"]!=pkg["project"]["entry"]["def"]:
                mods=copy.deepcopy(pkg["modules"]);del mods[mi]["definitions"][di]
                yield rebuild(pkg,mods)
            if fn["kind"]!="function":continue
            for bi,block in enumerate(fn["body"]["blocks"]):
                if block["id"]!=fn["body"]["entry"]:
                    mods=copy.deepcopy(pkg["modules"]);del mods[mi]["definitions"][di]["body"]["blocks"][bi]
                    yield rebuild(pkg,mods)
                for oi in range(len(block["operations"])):
                    mods=copy.deepcopy(pkg["modules"]);del mods[mi]["definitions"][di]["body"]["blocks"][bi]["operations"][oi]
                    yield rebuild(pkg,mods)

def negatives():
    rows={}
    for key,(pkg,wanted) in negative_models().items():
        path=HERE/"corpus/negative"/(key+".cj1");put(path,cj1.encode(pkg))
        initial=rejection(pkg);equal(initial["status"],"Rejected","initial negative verdict");equal(initial["code"],wanted,"negative "+key)
        rows[key]={"source":path.name,"expectedCode":wanted,"diagnostic":initial}
    pkg,wanted=negative_models()["memory"];original=pkg;detail=rows["memory"]["diagnostic"]["detail"]
    start=perf_counter()
    attempts=0;retained=0
    while attempts<48:
        for candidate in smaller(pkg):
            attempts+=1
            try:verdict=rejection(candidate)
            except AssertionError:continue
            if verdict["code"]==wanted and verdict["detail"].get("node")==detail.get("node"):
                pkg=candidate;retained+=1;break
        else:break
    reduced=HERE/"corpus/negative/memory-minimal.cj1";put(reduced,cj1.encode(pkg))
    actual=rejection(json.loads(reduced.read_bytes()));equal(actual["code"],wanted,"saved counterexample replay")
    if len(cj1.encode(pkg))>=len(cj1.encode(original)):raise AssertionError("reducer did not remove any fragment")
    return {"cases":rows,"minimization":{"source":"memory.cj1","reduced":reduced.name,"code":wanted,
            "elapsedSeconds":round(perf_counter()-start,6),"replayed":actual,"attempts":attempts,"acceptedReductions":retained,"beforeBytes":len(cj1.encode(original)),
            "afterBytes":len(cj1.encode(pkg)),"algorithm":"one-deletion fixed point for declarations, operations and non-entry blocks; budget 48"}}

def produce():
    jobs=[(name,pkg) for name,(pkg,_) in corpus().items()]
    with concurrent.futures.ProcessPoolExecutor(max_workers=4) as pool:
        futures={pool.submit(produce_one,x):x[0] for x in jobs}
        for f in concurrent.futures.as_completed(futures):
            n=futures[f]
            try:print(json.dumps(f.result()),flush=True)
            except BaseException as e:raise RuntimeError(n+": "+str(e)) from e

def properties(sir,oir,mir):
    """Graph-wide properties sampled on every generated typed function, including untaken paths."""
    def uniq(rows,field):
        keys=[r[field] for r in rows];equal(len(set(keys)),len(keys),"unique scoped "+field)
    count={"functions":0,"blocks":0,"nodes":0,"SSAuses":0,"edges":0,"edgeArguments":0,"physicalHomes":0}
    sf={tuple(f["id"]):f for f in sir["functions"]}
    mf={tuple(f["id"]):f for f in mir["functions"]}
    for f in oir["functions"]:
        function=tuple(f["id"]);count["functions"]+=1
        canonical=sf[function];machine=mf[function]
        equal(f["signature"],canonical["signature"],"SIR/OIR signature")
        equal(machine["signature"],canonical["signature"],"SIR/MIR signature")
        source={n["id"]:n for b in canonical["blocks"] for n in [*b["operations"],b["terminator"]]}
        blocks={b["id"]:b for b in f["blocks"]}
        uniq(f["blocks"],"id");uniq(f["values"],"id");uniq(f["edges"],"id")
        nodes=[n for b in f["blocks"] for n in [*b["operations"],b["terminator"]]]
        uniq(nodes,"id")
        count["nodes"]+=len(nodes);count["blocks"]+=len(blocks)
        positions={n["id"]:(bid,i) for bid,b in blocks.items() for i,n in enumerate([*b["operations"],b["terminator"]])}
        values={v["id"]:v for v in f["values"]}
        dom={b:({b} if b==f["entry"] else set(blocks)) for b in blocks}
        pred={b:set() for b in blocks}
        for edge in f["edges"]:
            pred[edge["to"]].add(edge["from"])
        changed=True
        while changed:
            changed=False
            for b,parents in pred.items():
                if b==f["entry"] or not parents:continue
                new={b}|set.intersection(*(dom[p] for p in parents))
                if new!=dom[b]:dom[b]=new;changed=True
        def defined(vid,b,idx):
            d=values[vid]["definition"];k=d["kind"]
            if k in ("literal","parameter"):return
            if k=="block":equal(d["block"] in dom[b],True,"phi dominates use");return
            equal(k,"operation","ordinary SSA operand");owner,j=positions[d["node"]]
            equal(owner in dom[b] and (b!=owner or j<idx),True,"SSA definition dominates use")
        for n in nodes:
            b,i=positions[n["id"]]
            typed=source[n["origin"]["node"]]
            equal(n["type"],typed["type"],"SIR/OIR instruction type")
            for operand in n["operands"]:
                ident=operand["value"];defined(ident,b,i)
                equal(operand["type"],values[ident]["type"],"SSA use type")
                count["SSAuses"]+=1
            if n["result"] is not None:
                value=values[n["result"]];equal(value["definition"].get("node"),n["id"],"single SSA producer")
                equal(value["type"],n["type"],"result type")
            equal(sorted(n["errors"]),sorted(typed["errors"]),"declared errors")
            equal(n["effects"],typed["effects"],"declared effects")
        for e in f["edges"]:
            args=e["arguments"];params=blocks[e["to"]]["parameters"];equal(len(args),len(params),"typed transfer arity")
            count["edges"]+=1
            for x,y in zip(args,params,strict=True):
                equal(values[x]["type"],values[y]["type"],"CFG argument type")
                d=values[x]["definition"]
                if d["kind"]=="payload":equal(d["edge"],e["id"],"edge-scoped payload")
                else:defined(x,e["from"],len(blocks[e["from"]]["operations"])+1)
                count["edgeArguments"]+=1
        plan=machine["plan"]
        equal(plan["frameBytes"]%16,0,"physical call stack alignment")
        positions_=plan["values"]
        for v,neighbors in plan["interference"].items():
            h=positions_[v]
            if h["kind"]!="reg":continue
            for w in neighbors:equal(positions_[w].get("reg")==h["reg"],False,"physical register conflict")
        for k,vs in plan["acrossCalls"].items():
            for v in vs:
                h=positions_[v]
                if h["kind"]=="reg":equal(h["reg"] in plan["saved"],True,"callee-preserved live home")
        count["physicalHomes"]+=len(positions_)
    return count


def check():
    from w6.oracle import observe,observe_oir,observe_sir
    from w6.pipeline import validate,STAGES
    from w6.provenance import trust
    baseline=trust()
    t=perf_counter();generated=corpus();generation_ms=round((perf_counter()-t)*1000,4)
    rows={}
    for name,(pkg,recipe) in generated.items():
        src=HERE/"corpus"/(name+".cj1");folder=HERE/"artifacts/generated"/name
        equal(src.read_bytes(),cj1.encode(pkg),"published canonical authority")
        manifest=folder/"program.manifest.json";m=json.loads(manifest.read_bytes());e=pkg["project"]["entry"];entry=(e["module"],e["def"])
        build=folder/"program.build"
        sir,oir,mir=[json.loads((build/("module."+layer)).read_bytes()) for layer in ("sir","oir","mir")]
        count=properties(sir,oir,mir)
        t=perf_counter();expected=observe(pkg)
        equal(observe_sir(sir,entry),expected,"source versus serialized SIR "+name)
        equal(observe_oir(oir,entry),expected,"source versus serialized OIR "+name)
        diff_ms=round((perf_counter()-t)*1000,4)
        if "expectedExit" in recipe:equal(expected["exitCode"],recipe["expectedExit"],"metamorphic exit "+name)
        report=validate(manifest,source=src,baseline=baseline,store=HERE/"results/evidence")
        stages=report["stages"]
        if report["status"]!="Accepted":
            raise AssertionError(name+" W6 "+json.dumps(report["diagnostics"],ensure_ascii=False)[:1600])
        equal(report["checked"],list(STAGES),"all W6 admission stages "+name)
        native=stages["execution"]["evidence"]["native"]
        wanted={k:expected[k] for k in ("exitCode","stdoutHex","stderrHex","packetsHex")}
        equal(native,wanted,"all actual externally visible observations")
        equal(expected["rights"]["active"],[],"no outstanding loans at successful process exit")
        rows[name]={"recipe":recipe,"source":"corpus/"+src.name,"sourceHash":pin(src.read_bytes()),
                    "generatorVersion":VERSION,"project":m["project"],"revision":m["revision"],"root":m["root"],
                    "manifest":"artifacts/generated/"+name+"/program.manifest.json","buildID":m["buildID"],
                    "artifactHash":m["artifactHash"],"expected":expected,"native":native,"properties":count,
                    "threeLayerOracleMs":diff_ms,"validationID":report["validationID"],"stages":{k:v["status"] for k,v in stages.items()}}
        print(name,"Accepted",flush=True)
    base=rows["meta-base"]
    for k,r in rows.items():
        if not k.startswith("meta-") or k=="meta-base":continue
        mode=k[5:]
        if mode!="constant":equal(r["native"],base["native"],"metamorphic stable observations "+mode)
        else:
            for f in ("stderrHex","stdoutHex","packetsHex"):equal(r["native"][f],base["native"][f],"same effect "+f)
            equal((base["native"]["exitCode"], r["native"]["exitCode"]),(17,31),"expected change of constant")
        if mode in ("independentModules","declarationOrder"):
            get_order=(lambda p:[m["id"] for m in p["modules"]]) if mode=="independentModules" else (lambda p:[d["id"] for m in p["modules"] if m["id"]=="app" for d in m["definitions"]])
            original=metamorphic()["base"][0];variant=metamorphic()[mode][0]
            a,b=get_order(original),get_order(variant)
            equal(a==b,False,"actual alternative publisher order")
            equal(base["sourceHash"],r["sourceHash"],"CJ1 normalization of set-like order")
            equal(base["artifactHash"],r["artifactHash"],"ELF remains byte identical for unordered declarations")
            r["beforeNormalization"]={"originalOrder":a,"testedOrder":b}
    equal(trust(),baseline,"sealed compiler stayed unchanged")
    negatives_path=HERE/"results/generation-negatives.json"
    if not negatives_path.exists():save(negatives_path,negatives())
    negative=json.loads(negatives_path.read_bytes())
    from w6.oracle import OutsideProfile
    expected_diagnostics={"type":"function return type","memory":"use after move","effects":"external action exceeds port/contract grant",
                          "structure":"unknown CFG target","memory-minimal":"use after move"}
    negative["independentDynamicDiagnoses"]={}
    for case,reason in expected_diagnostics.items():
        package=json.loads((HERE/"corpus/negative"/(case+".cj1")).read_bytes())
        try:observe(package)
        except OutsideProfile as ex:equal(str(ex),reason,"independent negative source path "+case)
        else:raise AssertionError("invalid source executed successfully: "+case)
        negative["independentDynamicDiagnoses"][case]=reason
    data={"status":"Accepted","generationMs":generation_ms,"version":VERSION,"baseSeed":SEED,"positiveCount":20,"metamorphicVariants":6,
          "propertyDomains":["scoped IDs","operand/result types","edge arity/types","declared and observed errors",
                             "SSA dominance","loan conflicts on executed paths","effects/order","ABI lives across calls","ELF and native observations"],
          "nativeScope":"Process status and exact bytes including packet boundaries. Internal rights, memory and first errors are compared across reference layers; uninstrumented internal events are not directly observable in the ELF.",
          "rows":rows,"negativeEvidence":negative,"negativeEvidenceSHA256":pin(negatives_path.read_bytes())}
    save(HERE/"results/generated.json",data)
    print("W6 generated: 20 positive, 6 metamorphic plus base, 4 negative",flush=True)

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("action",choices=["produce","negatives","check","sample"])
    parser.add_argument("--seed",type=lambda n:int(n,0),default=SEED)
    parser.add_argument("--index",type=int,default=0)
    parser.add_argument("--output",type=Path)
    opt=parser.parse_args();action=opt.action
    if action=="produce":produce()
    elif action=="negatives":save(HERE/"results/generation-negatives.json",negatives())
    elif action=="sample":
        if opt.output is None:parser.error("--output is required for sample")
        if not 0<=opt.index<256:parser.error("index outside 0..255")
        pkg,recipe=positive(opt.index,seed=opt.seed)
        put(opt.output,cj1.encode(pkg));print(json.dumps(recipe))
    else:check()

