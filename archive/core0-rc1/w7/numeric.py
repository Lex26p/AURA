"""Run the selected native ELF and compare every value against independent numeric rules."""
from collections import Counter
import json
import operator
from time import perf_counter

from w5.tests import numeric as old
from w6.common import ROOT, Issue, need, parse, sha, wire
from w6.evidence import publish
from w6.harness import run
from w6.numeric import expected
from w6.pipeline import validate
from w6.provenance import trust
from .numeric_build import OUT
from .numeric_inputs import CMP, COUNT, OPS, SEEDS, operands


def checked_receipt(executable,source,stage,baseline,dest):
    receipt=validate(executable,source=source,stage=stage,baseline=baseline,fresh=True)
    publish(dest,receipt)
    need(receipt["status"]=="Accepted","IndependentStage",{"subject":source.name,"stage":stage,"diagnostics":receipt["diagnostics"]})
    return receipt


def native(executable,source,name,stage,baseline):
    dest=ROOT/"w7/results/numeric-raw"
    dest.mkdir(parents=True,exist_ok=True)
    r=checked_receipt(executable,source,stage,baseline,dest/(name+".validation.json"))
    image=executable.read_bytes()
    need(sha(image)==r["artifactHash"],"ImageChanged",name)
    o=run(image,timeout=50)
    need((o["exitCode"],o["signal"],o["stderr"])==(0,None,b""),"NativeOutcome",[name,o["exitCode"],o["signal"],o["stderr"].hex()])
    data=o["stdout"]
    (dest/(name+".bin")).write_bytes(data)
    return data,{"name":name,"stage":stage,"revision":r["revision"],"root":r["root"],"artifactHash":sha(image),
                 "sourceHash":sha(source.read_bytes()),"buildID":r["buildID"],"validationID":r["validationID"],
                 "validation":"w7/results/numeric-raw/"+name+".validation.json","bytes":len(data),
                 "trace":"w7/results/numeric-raw/"+name+".bin","traceHash":sha(data),"exitCode":o["exitCode"],
                 "signal":o["signal"],"stderrHex":o["stderr"].hex(),"nativeMs":o["elapsedMs"]}


def legacy(baseline):
    out={}
    for name in ("pairs","first","words"):
        folder=ROOT/"w5/artifacts/numeric"/name
        raw,receipt=native(folder/"program",ROOT/"w5/examples/numeric"/(name+".cj1"),name,"elf",baseline)
        if name=="pairs":
            receipt["sample"]=old.check_pairs(raw)
            for a in range(256):
                for b in range(256):
                    for opid,kind in enumerate(("add","sub","mul"),1):
                        tag,v=expected(kind,a,b,8)
                        pos=((a*256+b)*3+opid-1)*6
                        need(raw[pos:pos+6]==bytes([a,b,opid,opid if tag else 0,tag,v]),"U8Oracle",[a,b,kind])
        elif name=="first":
            receipt["sample"]=old.check_first(raw)
            for x in range(256):
                tag,val=expected("mul",2,x,8)
                site=1 if tag else 0
                if tag==0:
                    tag,val=expected("sub",val,1,8)
                    site=2 if tag else 0
                need(raw[10*x+7:10*x+10]==bytes([site,tag,val]),"U8FirstOracle",x)
        else:
            receipt["sample"]=old.check_words(raw)
            for i,(op,args) in enumerate(old.vectors()):
                k=op.split(".")[1]
                tag,v=expected(k,args[0],args[1] if len(args)==2 else 0,32)
                need(raw[36*i+3:36*i+36]==bytes([tag])+bitword(v),"U32Oracle",i)
        out[name]=receipt
    return out


def bitword(v):
    return bytes(map(int,f"{v:032b}"))


def observe_rows(rows,data):
    size=34*len(OPS)+len(CMP)
    need(len(data)==size*len(rows),"NumericFraming",{"expected":size*len(rows),"observed":len(data)})
    counts={op:Counter() for op in OPS}
    order={cmp:Counter() for cmp in CMP}
    first_examples={}
    for i,(a,b) in enumerate(rows):
        vals=[expected(op,a,b,32) for op in ("add","sub","mul")]
        narrow=expected("convert",a,0,32)
        widen=expected("widen",a%256,0,32)
        mt,mv=vals[2]
        chain=(mt,mv) if mt else expected("sub",mv,a,32)
        for oi,(op,(tag,v)) in enumerate(zip(OPS,[*vals,narrow,widen,chain],strict=True)):
            site=(tag if op=="chain" else oi+1) if tag else 0
            offset=i*size+oi*34
            want=bytes([site,tag])+bitword(v)
            got=data[offset:offset+34]
            need(got==want,"NumericDivergence",{"index":i,"a":a,"b":b,"op":op,"offset":offset,
                                               "expected":want.hex(),"observed":got.hex()})
            state=("Ok","Overflow","Underflow","OutOfRange")[tag]
            counts[op][state]+=1
            if op=="chain" and state not in first_examples:
                first_examples[state]={"index":i,"a":a,"b":b,"site":site,"tag":tag,"u32":v}
        for j,op in enumerate(CMP):
            cmp=getattr(operator,op)
            want=int(cmp(a,b))
            need(want==int(cmp(a.to_bytes(4,"big"),b.to_bytes(4,"big"))),"OracleOrder",[op,a,b])
            observed=data[i*size+34*len(OPS)+j]
            need(want==observed,"UnsignedComparison",[i,op,a,b,want,observed])
            order[op][("false","true")[want]]+=1
    return {"inputRows":len(rows),"checkedArithmetic":3*len(rows),"firstErrorExamples":first_examples,
            "arithmeticOutcomes":counts,"comparisonOutcomes":order,"cases":(len(OPS)+len(CMP))*len(rows)}


def main():
    t=perf_counter()
    baseline=trust()
    results=legacy(baseline)
    all_rows=operands()
    for name,rows,stage in (("witness",all_rows[:4],"execution"),("stress",all_rows,"elf")):
        exe=OUT/name/"program";source=OUT/name/"source.cj1"
        raw,meta=native(exe,source,name,stage,baseline)
        meta["sample"]=observe_rows(rows,raw)
        meta["operandPairHash"]=sha(wire(rows))
        results[name]=meta
    report={"status":"Accepted","seeds":list(SEEDS),"freshDistinctPairs":len(SEEDS)*COUNT,
            "freshArithmeticCases":len(SEEDS)*COUNT*3,"distinctSeededArithmeticRule":"(operation,a,b) excluded from W5/W6 numeric corpus",
            "vectorOrder":list(OPS)+list(CMP),"chain":"first Result of a*b then product-a, propagated from nested calls",
            "rawFormat":"input order from numeric_inputs.operands(); six [site,tag,32 one-byte bits MSB first] then six 0/1 comparisons",
            "W0U32":13,"W0U8First":256,"U8Pairs":65536,"U8Operations":196608,"programs":results,
            "elapsedSeconds":round(perf_counter()-t,3),"limits":"finite U32 samples; stress stream qualified with two W6 numeric rules, W6 static stages and bounded native harness; generic W6 dynamic trace on the smaller subject"}
    publish(ROOT/"w7/results/numeric.json",report)
    print("Accepted",report["freshArithmeticCases"],"new arithmetic cases; U8",report["U8Operations"],flush=True)


if __name__=="__main__":
    try:
        main()
    except Issue as exc:
        publish(ROOT/"w7/results/numeric-failure.json",{"status":exc.status,"code":exc.code,"detail":exc.detail})
        raise
