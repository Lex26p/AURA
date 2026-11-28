#!/usr/bin/env python3
"""AURA W4 black-box acceptance against sealed W0–W3 and native SysV observations."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import traceback
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w4.tests import programs as pg, native, mutations
from w1.frontend import load
from w1.testdata import publish
from w1.wire import cj1, OPS, verify_baseline
from w2.semantic import compile_result
from w3.api import build as operational
from w4.api import build, validate, verify_lowering
from w4.codegen import emit, validate_artifact
from jsonschema import Draft202012Validator

eq=native.eq
CRITERIA=["Versioned MIR/1 schema","Automatic OIR lowering","Core0 instruction selection","U8/U32 machine operations",
          "First checked failure","Frozen numeric oracle","Register allocation","Spill and reload","Frames",
          "System V calling convention","CALL and RET","Machine blocks match OIR","MemoryDependencies","EffectDependencies",
          "ErrorDependencies","Result codecs","Instruction provenance","Deterministic backend","Assembly artifact",
          "Independent instruction decoding","Independent validator","MIR corruption rejected","Preserved observations",
          "New general programs","Positive acceptance","Negative acceptance","Preserved W0–W3","W5 handoff"]


def sha(raw): return hashlib.sha256(raw).hexdigest()


def sealed():
    eq(verify_baseline(),42,"approved W0 manifest count")
    out={"W0":sha((ROOT/"manifests/baseline.json").read_bytes())}
    eq(out["W0"],"038c22fcf16d3d2b4e3bb29b6d963d071a28775019beb2e344370fec4aaf3686","W0 approved digest")
    for stage,num in (("w1",9),("w2",15),("w3",19)):
        text=(ROOT/(stage.upper()+"_ACCEPTANCE.md")).read_text(encoding="utf8")
        pattern=r"\| (\w+\.py) \| ([a-f0-9]{64}) \|" if stage=="w1" else r"\| `("+stage+r"/[^`]+)` \| `([a-f0-9]{64})` \|"
        signed=dict(re.findall(pattern,text))
        eq(len(signed),num,stage+" source count")
        for name,digest in signed.items():
            q=ROOT/stage/name if stage=="w1" else ROOT/name
            eq(sha(q.read_bytes()),digest,"baseline "+str(q))
        for fname in ({"w1":["w1/acceptance.json"],"w2":["w2/tests/results.json","w2/examples/relay.sir"],
                       "w3":["w3/tests/results.json","w3/examples/relay.oir"]}[stage]):
            eq(sha((ROOT/fname).read_bytes()) in text,True,"sealed "+fname)
        out[stage]=signed
    return out


class Corpus:
    def __init__(self, tmp):
        self.tmp=Path(tmp)
        self.memo={}
        self.libraries={}

    def create(self, path):
        obj=json.loads(path.read_bytes())
        op=operational(compile_result(load(path,revision=obj["revisionID"])))
        mir=build(op)
        graph,machine=op.model(),mir.model()
        eq(mutations.wire_hash(machine),mir.mir_hash,"independent MIR domain digest")
        eq(machine["oirHash"],op.oir_hash,"OIR identity")
        eq(machine["root"],op.root,"snapshot identity")
        out=validate(machine,op)
        eq(out["status"],"Accepted","pinned MIR admission "+repr(out))
        return op,graph,mir,machine

    def get(self, name):
        if name in self.memo:return self.memo[name]
        if name in pg.EXAMPLES:
            path=ROOT/"w4/examples"/(name+".cj1")
            eq(path.read_bytes(),cj1.encode(pg.EXAMPLES[name]()),"published fixture "+name)
        elif name=="piecewise":
            path=self.tmp/"piecewise.cj1";path.write_bytes(cj1.encode(cj1.data("fixtures/positive/piecewise.json")))
        else:
            path=ROOT/"w2/examples"/(name+".cj1")
        self.memo[name]=self.create(path)
        return self.memo[name]

    def native(self, name, callback):
        op,graph,mir,model=self.get(name)
        asm=emit(model)
        if name not in self.libraries:
            verdict=validate_artifact(asm,model)
            eq(verdict["status"],"Accepted","decoder "+name+" "+repr(verdict))
            self.libraries[name]=native.Library(self.tmp,name,asm,model)
        lib=self.libraries[name]
        return native.isolated(lambda:callback(lib,graph))

    def generated(self, package):
        p=self.tmp/(package["revisionID"][7:]+".cj1")
        p.write_bytes(cj1.encode(package))
        return self.create(p)


def summary(c,name):
    op,graph,mir,m=c.get(name)
    source={tuple(f["id"]):{n["id"] for b in f["blocks"] for n in b["operations"]+[b["terminator"]]} for f in graph["functions"]}
    for f in m["functions"]:
        eq(set(f["dependencyMap"]),source[tuple(f["id"])],"all operational nodes have anchors")
    return {"revision":op.revision,"root":op.root,"oirHash":op.oir_hash,"mirHash":mir.mir_hash,
            "functions":len(m["functions"]),"machineBlocks":sum(len(f["blocks"]) for f in m["functions"]),
            "instructions":sum(len(b["instructions"]) for f in m["functions"] for b in f["blocks"]),
            "MIRBytes":len(mir.export_result()),"asmBytes":len(emit(m).encode())}


def views(c):
    _,_,_,m=c.get("pressure")
    f=next(f for f in m["functions"] if f["id"][-1]=="run")
    plan=f["plan"];homes=plan["values"]
    regs={v:row["reg"] for v,row in homes.items() if row["kind"]=="reg"}
    live=plan["acrossCalls"]
    eq(bool(live),True,"values live across calls")
    eq(any(len(v)>5 for v in live.values()),True,"more live values than callee-saved registers")
    spill=[(v,loc["slot"]) for v,loc in homes.items() if loc["kind"]=="stack" and v.startswith("v:wide")]
    eq(bool(spill),True,"spilled scalar SSA")
    loads=[]; stores=[]
    for val,slot in spill:
        offset=plan["slots"][slot]["offset"]
        expr=f"[rbp-{offset}]"
        for b in f["blocks"]:
            for n in b["instructions"]:
                args=n["operands"]
                if n["mnemonic"].startswith("mov") and len(args)==2:
                    if expr in args[0]:stores.append([val,n["id"]])
                    if expr in args[1]:loads.append([val,n["id"]])
    eq(bool(stores and loads),True,"actual native saves and reloads for spilled values")
    for v,others in plan["interference"].items():
        if v in regs:
            eq(all(regs.get(w)!=regs[v] for w in others),True,"no GP collision at occupied ranges")
    return {"registerHomes":regs,"acrossCalls":live,"spillSlots":dict(spill),"savedAt":stores,"reloadedAt":loads,
            "nonvolatileSaves":plan["saved"],"frameBytes":plan["frameBytes"],"outgoingBytes":plan["outgoingBytes"]}


def empty_frame(c):
    # A zero-argument Unit leaf cannot communicate by a return register.
    # Call it directly and twice inside an independent observable computation.
    lang=pg.c
    idle=lang.linear("idle",[],"Unit",[],lang.unit())
    word=0xF106C83A
    const={"id":"word","kind":"static","name":"word","visibility":"private",
           "type":"U32","initial":{"u32":word}}
    operations=[lang.call("first","idle"),lang.n("address","static.place",{"module":"app","def":"word"}),
                lang.n("loaded","ref.load",lang.v("address")),lang.call("second","idle")]
    run=lang.linear("run",[],"U32",operations,lang.ret(lang.v("loaded")))
    op,_,mir,m=c.generated(lang.one("emptyFrameAndStatic",[idle,const,run]))
    leaf=next(f for f in m["functions"] if f["id"][-1]=="idle")
    eq(leaf["plan"]["frameBytes"],0,"the empty leaf reserves zero frame bytes")
    eq(leaf["plan"]["slots"],{},"empty leaf has no frame objects")
    eq(leaf["plan"]["abi"]["arguments"],[],"empty leaf takes no arguments")
    eq(leaf["plan"]["abi"]["result"],"unit","empty leaf returns Unit")
    image,=m["statics"]
    data_ref,=[r for r in m["relocations"] if r["kind"]=="data-pcrel32"]
    eq(data_ref["symbol"],image["symbol"],"read references the declared static")
    eq(data_ref["addend"],-4,"RIP-relative relocation addend")
    eq(m["symbols"][image["symbol"]]["section"],".rodata","static section")
    eq(sum(r["symbol"]==leaf["symbol"] for r in m["relocations"]),2,"two real calls to the empty leaf")
    asm=emit(m)
    proof=validate_artifact(asm,m)
    eq(proof["status"],"Accepted","decoder accepts empty frame and static reference")
    lib=native.Library(c.tmp,"empty-frame",asm,m)
    data=c.tmp/"static-image.bin"
    native.tool(["objcopy","-O","binary","--only-section=.rodata",str(c.tmp/"empty-frame.o"),str(data)])
    expected=word.to_bytes(4,"little")
    eq(data.read_bytes(),expected,"actual assembler static image")
    def invoke():
        eq(lib.fn("idle",None,[])(),None,"direct empty return")
        result=lib.fn("run",native.U32,[])()
        eq(result,word,"return through nested empty calls and RIP-relative read")
        return result
    return {"oirHash":op.oir_hash,"mirHash":mir.mir_hash,"frameBytes":0,"staticBytes":expected.hex(),
            "dataRelocation":data_ref,"callCount":2,"observedNativeU32":native.isolated(invoke)}


def reuse(c):
    evidence=[]
    for name in ("arithmetic","records","arguments","pressure","swap","numeric"):
        for fn in c.get(name)[3]["functions"]:
            p=fn["plan"]
            assigned={}
            for val,loc in p["values"].items():
                if loc["kind"]=="reg":assigned.setdefault(loc["reg"],[]).append(val)
            for reg,ids in assigned.items():
                if len(ids)>1:
                    a,b=ids[:2]; eq(b in p["interference"].get(a,[]),False,"shared register requires disjoint ranges")
                    evidence.append({"function":fn["id"],"register":reg,"values":[a,b]})
            if evidence:return evidence
    raise AssertionError("no reused register")


def growth(c):
    rows=[]
    for k in (2,6,12):
        pkg=pg.c.growth(k)
        before=time.perf_counter()
        op,_,mir,m=c.generated(pkg)
        mid=time.perf_counter()
        repeat=build(op)
        done=time.perf_counter()
        asm=emit(m)
        eq(repeat.export_result(),mir.export_result(),"repeat bytes")
        rows.append({"family":"cfg","functions":len(m["functions"]),"blocks":sum(len(f["blocks"]) for f in m["functions"]),
                     "instructions":sum(len(b["instructions"]) for f in m["functions"] for b in f["blocks"]),
                     "inputAndFirstBuildMs":round(1000*(mid-before),3),"MIRWithValidationMs":round(1000*(done-mid),3),
                     "asmBytes":len(asm.encode()),"mirBytes":len(mir.export_result()),"mirHash":mir.mir_hash})
    for k in (4,11,24):
        op,_,mir,m=c.generated(pg.pressure(k)); start=time.perf_counter(); repeat=build(op)
        f=next(f for f in m["functions"] if f["id"][-1]=="run")
        rows.append({"family":"live","liveInputs":k,"MIRWithValidationMs":round((time.perf_counter()-start)*1000,3),
                     "frameBytes":f["plan"]["frameBytes"],"values":len(f["plan"]["values"]),
                     "mirBytes":len(mir.export_result()),"asmBytes":len(emit(m).encode())})
    for k in (6,24):
        leaf=pg.c.linear("keep",[pg.c.param("input","U32")],"U32",[],pg.c.ret(pg.c.p("input")))
        prior=pg.c.p("seed");chain=[]
        for i in range(k):
            name="invoke"+str(i);chain.append(pg.c.call(name,"keep",prior));prior=pg.c.v(name)
        main=pg.c.linear("run",[pg.c.param("seed","U32")],"U32",chain,pg.c.ret(prior))
        op,_,mir,m=c.generated(pg.c.one("callGrowth"+str(k),[leaf,main]))
        start=time.perf_counter();repeat=build(op)
        eq(repeat.export_result(),mir.export_result(),"repeat dependent calls")
        count=sum(n["mnemonic"]=="call" for f in m["functions"] for b in f["blocks"] for n in b["instructions"])
        eq(count,k,"every direct call remains in assembly")
        rows.append({"family":"calls","calls":k,"mirBytes":len(mir.export_result()),"asmBytes":len(emit(m).encode()),
                     "MIRWithValidationMs":round(1000*(time.perf_counter()-start),3)})
    return rows


def deterministic(c):
    op,graph,mir,m=c.get("imported")
    offsets=[t["offset"] for f in m["functions"] for b in f["blocks"] for ins in b["instructions"]
             for t in ins["operandTypes"] if t.get("base")=="rbp" and t.get("offset",0)<0]
    eq(bool(offsets),True,"export/import fixture exercises signed RBP displacements")
    package=json.loads((ROOT/"w4/examples/imported.cj1").read_bytes())
    other=c.tmp/"reverse"
    publish(other,package,reverse=True)
    second=build(operational(compile_result(load(other,revision=op.revision))))
    eq(second.export_result(),mir.export_result(),"reversed publication order")
    oi=c.tmp/"program.oir";mi=c.tmp/"program.mir";asmfile=c.tmp/"program.s"
    oi.write_bytes(op.export_result());mi.write_bytes(mir.export_result());asmfile.write_text(emit(m),encoding="utf8")
    cli=[sys.executable,"-B",str(ROOT/"w4/aura.py")]
    def invoke(args,code=0,seed=0):
        p=subprocess.run([*cli,*map(str,args)],cwd=ROOT,env={**os.environ,"PYTHONHASHSEED":str(seed)},
                         capture_output=True,timeout=60)
        eq(p.returncode,code,"CLI exit: "+str((p.stderr or p.stdout)[:280]))
        return p.stdout or p.stderr
    op_pin=["--oir-hash",op.oir_hash]; mi_pin=["--mir-hash",mir.mir_hash]
    for seed in (5,37,587):
        eq(invoke(["mir","build",oi,*op_pin],seed=seed),mi.read_bytes(),"separate-process deterministic MIR")
        eq(invoke(["codegen","x86_64",mi,*mi_pin],seed=seed),asmfile.read_bytes(),"separate-process assembly")
    eq(invoke(["mir","export",oi,*op_pin]),mi.read_bytes(),"canonical export")
    calls=[["mir","inspect",mi],["mir","validate",mi,"--source",oi,*op_pin],["mir","verify",oi,mi,*op_pin],
           ["codegen","validate",asmfile,"--source",mi,*mi_pin]]
    results=[json.loads(invoke(args)) for args in calls]
    eq(all(r["status"]=="Accepted" for r in results[1:]),True,"public verification operations")
    return {"PYTHONHASHSEED":[5,37,587],"differentPublisherOrder":True,"minimumSignedRbpOffset":min(offsets),"MIRHash":mir.mir_hash,
            "assemblySHA256":sha(asmfile.read_bytes()),"operations":[str(x[1]) for x in calls]}


def block_role_faults(c):
    from copy import deepcopy
    op, _, mir, _ = c.get("swap")
    evidence = []
    for fault, role in (("duplicate-edge","edge"),("duplicate-source","source"),
                        ("frame-claims-edge","prologue"),("source-claims-edge","source")):
        model = mir.model()
        fn = next(f for f in model["functions"] if f["id"][-1]=="run")
        blocks = fn["blocks"]
        original = next(b for b in blocks if b["role"]==role)
        if fault.startswith("duplicate"):
            # Keep local IDs, provenance, predecessor metadata and the outer hash
            # consistent. The duplicate precedes the original in wire order.
            extra = deepcopy(original)
            extra["id"] = extra["label"] = original["label"]+"_duplicate"
            extra["predecessors"] = []
            for index, ins in enumerate(extra["instructions"]):
                ins["id"] = ins["origin"]["mirNode"] = extra["id"]+"."+str(index)
            for successor in set(extra["successors"]):
                target = next(b for b in blocks if b["id"]==successor)
                target["predecessors"] = sorted([*target["predecessors"],extra["id"]])
            blocks.insert(blocks.index(original),extra)
        else:
            original["edge"] = next(b["edge"] for b in blocks if b["role"]=="edge")
        model["mirHash"] = mutations.wire_hash(model)
        result = validate(model,op)
        eq(result["status"],"Rejected","CFG projection "+fault+" "+repr(result))
        diag = result["diagnostic"]
        eq(diag["code"],"InvalidTransition","CFG role diagnosis for "+fault)
        evidence.append({"fault":fault,"mirHash":model["mirHash"],"code":diag["code"],"rule":diag["rule"]})
    return evidence


def run(tmp):
    c=Corpus(tmp);rows=[]
    def case(name,kind,criteria,work):
        row={"case":name,"kind":kind,"criteria":sorted(set(criteria+[25 if kind=="positive" else 26]))}
        try:
            row["evidence"]=work();row["status"]="Accepted"
        except Exception:
            row["status"]="Rejected";row["error"]=traceback.format_exc(limit=7)
            print(name,"FAILED",row["error"][-700:],flush=True)
        rows.append(row)
    case("sealed-baselines","positive",[27],sealed)
    for name in pg.EXAMPLES:
        case("new-"+name,"positive",[1,2,3,12,17,24,28],lambda n=name:summary(c,n))
        extra={"port":[14,16],"notify":[14],"arguments":[7,9,10,11],"pressure":[7,8,9,10,11],
               "history":[13],"swap":[9,12],"arithmetic":[4,5,15,16],"records":[9,10,11],
               "borrowed":[11,13],"indexed":[13,15],"enum":[12],"imported":[10,11,12]}[name]
        case("native-"+name,"positive",[19,20,23,*extra],
             lambda n=name:c.native(n,lambda lib,g:native.example(n,lib,g,c.tmp)))
    def all_ops():
        source=set();instructions=set(); objects=0
        for path in sorted((ROOT/"w2/examples").glob("*.cj1")):
            _,o,_,m=c.create(path)
            source.update(n["opcode"] for f in o["functions"] for b in f["blocks"] for n in b["operations"]+[b["terminator"]])
            instructions.update(n["opID"] for f in m["functions"] for b in f["blocks"] for n in b["instructions"])
            asm=emit(m); verdict=validate_artifact(asm,m);eq(verdict["status"],"Accepted","decoder "+repr(verdict))
            objects+=1
        eq(source,set(OPS),"all W0 operations have machine lowering")
        return {"opIDs":sorted(source),"machineOpIDs":sorted(instructions),"decodedET_REL":objects}
    case("all-registered-opcodes","positive",[3,12,19,20],all_ops)
    case("all-U8-first-failure","positive",[4,5,6,15,16,23],
         lambda:c.native("piecewise",lambda lib,g:native.u8_oracle(lib,g,cj1.data("oracle/u8.json"))))
    case("U32-oracle-and-unsigned-comparisons","positive",[4,6,16,23],
         lambda:c.native("numeric",lambda lib,g:native.numeric(lib,g,cj1.data("oracle/u32.json"))))
    case("empty-frame-and-readonly-static","positive",[9,10,11,13,19,20,23],lambda:empty_frame(c))
    case("allocation-witness","positive",[7,8,9,11],lambda:views(c))
    case("register-reuse","positive",[7,8],lambda:reuse(c))
    for name,label in mutations.CASES.items():
        def altered(key=name,which=label):
            op,_,_,m=c.get(which);damaged=mutations.corruption(m,key)
            result=validate(damaged,op);pair=verify_lowering(op,damaged)
            eq(result["status"],"Rejected","reject mutation "+key+" "+repr(result))
            eq(pair["status"],"Rejected","source-relative rejection "+key)
            d=result["diagnostic"];eq(pair["diagnostic"]["code"],d["code"],"diagnostic stable across API")
            eq(d["code"],mutations.EXPECTED_CODES[key],"expected diagnosis for "+key)
            eq(bool(d["rule"]),True,"structured rejection")
            return {"code":d["code"],"rule":d["rule"],"field":d.get("field"),"mirHash":damaged["mirHash"]}
        ids={"wrong-register":[7],"interference":[7],"operand-size":[3],"unknown-opcode":[3],"unsupported-isa":[3],
             "stack-alignment":[9,10],"stack-slot":[8,9],"bad-call":[11],"bad-ret":[11],"missing-overflow-check":[5,15],
             "missing-external-effect":[14],"dependent-order":[13,23],"branch-target":[12],"origin":[17],
             "oir-hash":[2],"snapshot":[2],"result-codec":[16],"coherent-wrong-immediate":[23],
             "removed-memory-dependency":[13],"removed-error-dependency":[15],"removed-effect-dependency":[14]}[name]
        case("damage-"+name,"negative",[21,22,*ids],altered)
    case("damage-machine-block-roles","negative",[12,17,21,22],lambda:block_role_faults(c))
    def damaged_assembly():
        _,_,_,m=c.get("history"); asm=emit(m)
        wrong=asm.replace("ret\n","ud2\n",1)
        if wrong==asm:raise AssertionError("assembly ret spelling not found")
        result=validate_artifact(wrong,m);eq(result["status"],"Rejected","damaged artifact")
        eq(result["diagnostic"]["code"],"ArtifactMismatch","corrupt assembly diagnostic")
        return {"diagnostic":result["diagnostic"],"original":sha(asm.encode()),"damaged":sha(wrong.encode())}
    case("damage-machine-artifact","negative",[19,20,22],damaged_assembly)
    def rejected_object():
        _,_,_,m=c.get("history");path=c.tmp/"text-corrupt.s";obj=c.tmp/"text-corrupt.o"
        path.write_text(emit(m),encoding="utf8")
        native.tool(["as","-L","--64","-o",str(obj),str(path)])
        raw=bytearray(obj.read_bytes())
        before=validate_artifact(bytes(raw),m);eq(before["status"],"Accepted","valid ET_REL")
        # Decode ELF64 section headers to locate the actual .text, independently
        # of the decoder used by W4. Change a byte in the first instruction.
        import struct
        shoff=struct.unpack_from("<Q",raw,40)[0];width,count,names=struct.unpack_from("<HHH",raw,58)
        sh=lambda index:struct.unpack_from("<IIQQQQIIQQ",raw,shoff+width*index)
        strings=sh(names);table=raw[strings[4]:strings[4]+strings[5]]
        sections=[sh(i) for i in range(count)]
        text=next(x for x in sections if table[x[0]:].split(b"\x00",1)[0]==b".text")
        original=raw[text[4]];raw[text[4]]^=1
        after=validate_artifact(bytes(raw),m)
        eq(after["status"],"Rejected","changed actual .text byte")
        eq(after["diagnostic"]["code"],"ArtifactMismatch","corrupt object diagnostic")
        return {"selectedOffset":text[4],"old":original,"new":raw[text[4]],"validObject":before["objectHash"],
                "diagnostic":after["diagnostic"]}
    case("damage-object-text-byte","negative",[19,20,22],rejected_object)
    def absent_decoder():
        _,_,_,m=c.get("history")
        with patch.dict(os.environ,{"PATH":str(c.tmp/"no-tools")}):
            out=validate_artifact(emit(m),m)
        eq(out["status"],"Unknown","unavailable decoder")
        eq(out["diagnostic"]["code"],"InvalidEvidence","missing independent decoder diagnostic")
        return out["diagnostic"]
    case("unknown-independent-decoder","negative",[20,21],absent_decoder)
    def schema():
        path=ROOT/"w4/mir-1.schema.json";spec=json.loads(path.read_bytes())
        Draft202012Validator.check_schema(spec)
        validator=Draft202012Validator(spec); good=c.get("arguments")[3]
        validator.validate(good)
        eq(validator.is_valid(dict(good,format="invalid")),False,"versioned MIR schema")
        return {"id":spec["$id"],"schemaSHA256":sha(path.read_bytes())}
    case("MIR-schema","positive",[1,28],schema)
    def independent():
        op,g,mir,m=c.get("history")
        with patch("w4.select_x64.select_function",side_effect=AssertionError("selector called by validator")):
            result=verify_lowering(op,m)
        eq(result["status"],"Accepted","selector-free validation "+repr(result))
        duplicate=mir.model();duplicate["functions"].clear();eq(bool(mir.model()["functions"]),True,"consumer copy is independent")
        return {"status":result["status"],"MIRHash":mir.mir_hash}
    case("independent-validator-and-immutable-handoff","positive",[17,21,23,28],independent)
    def unknown(mode):
        op,g,mir,m=c.get("swap")
        if mode=="source":
            verdict=validate(m)
        elif mode=="pin":
            verdict=validate(m,g)
        else:
            verdict=verify_lowering(op,m,budget=1)
        eq(verdict["status"],"Unknown","missing evidence/budget: "+str(verdict))
        eq(verdict["diagnostic"]["code"],"ResourceLimit" if mode=="budget" else "InvalidEvidence","missing evidence diagnostic")
        return verdict["diagnostic"]
    for mode in ("source","pin","budget"):
        case("unknown-"+mode,"negative",[2,21,28],lambda mode=mode:unknown(mode))
    case("isolated-determinism-and-cli","positive",[18,19,20,28],lambda:deterministic(c))
    case("growth-and-register-pressure","positive",[7,8,18,19],lambda:growth(c))
    return rows


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--report",type=Path)
    ns=parser.parse_args()
    start=time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="aura-w4-") as folder: rows=run(folder)
    matrix=[]
    for ident,name in enumerate(CRITERIA,1):
        group=[r for r in rows if ident in r["criteria"]]
        status="Accepted" if group and all(r["status"]=="Accepted" for r in group) else "Rejected" if group else "Unknown"
        matrix.append({"id":ident,"criterion":name,"status":status,"cases":[r["case"] for r in group]})
    ok=all(r["status"]=="Accepted" for r in [*rows,*matrix])
    d={"status":"Accepted" if ok else "Rejected","counts":dict(Counter(r["status"] for r in rows)),
       "elapsedSeconds":round(time.perf_counter()-start,3),"platform":platform.platform(),
       "distro":platform.freedesktop_os_release()["PRETTY_NAME"],"python":platform.python_version(),
       "tools":{t:native.tool([t,"--version"]).decode().splitlines()[0] for t in ("as","ld","objdump","gcc")},
       "criteria":matrix,"scenarios":rows}
    if ns.report:ns.report.write_text(json.dumps(d,indent=2,ensure_ascii=False)+"\n",encoding="utf8")
    print(json.dumps({k:d[k] for k in ("status","counts","elapsedSeconds")}))
    return int(not ok)


if __name__=="__main__":sys.exit(main())
