"""Native differential numeric qualification. Both arithmetic rules are compiler-independent."""
import operator
from time import perf_counter
from .common import ROOT, BASE, need, parse, sha, wire
from .harness import run
from .number_inputs import OPS, SEED, cases
from .evidence import publish


def semantic(op, a, b, bits):
    top=(1<<bits)-1
    if op=="widen":
        return 0,a
    if op=="convert":
        return (0,a) if a<=255 else (3,0)
    exact={"add":operator.add,"sub":operator.sub,"mul":operator.mul}[op](a,b)
    return (2,0) if exact<0 else (1,0) if exact>top else (0,exact)


def bits_oracle(op,a,b,bits):
    mask=(1<<bits)-1
    if op=="widen":
        return 0,a & 255
    if op=="convert":
        return (3,0) if a >> 8 else (0,a & 255)
    if op=="sub" and a<b:
        return 2,0
    if op=="mul":
        if a and b>mask//a:
            return 1,0
        value=sum(a<<k for k in range(bits) if (b>>k)&1)
    else:
        if op=="add" and a>mask-b:
            return 1,0
        value=a
        carry=b if op=="add" else (-b & mask)
        while carry:
            value,carry=(value^carry)&mask,((value&carry)<<1)&mask
    return 0,value


def expected(op,a,b,bits):
    val=semantic(op,a,b,bits)
    need(val==bits_oracle(op,a,b,bits),"OracleDisagreement",[op,a,b,bits])
    return val


def observe(folder,key):
    from .machine import check
    exe=folder/"program"
    raw=exe.read_bytes()
    m=parse((folder/"program.manifest.json").read_bytes())
    need(sha(raw)==m["artifactHash"],"NumericIdentity",key)
    files={n:(folder/"program.build"/n).read_bytes() for n in m["intermediates"]}
    for stage in ("assembly","object","elf"):
        check(stage,m,files,raw)
    o=run(raw,timeout=45)
    need((o["exitCode"],o["signal"],o["stderr"])==(0,None,b""),"NumericExecution",key)
    out=BASE/"results/numeric-output"/(key+".bin")
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_bytes(o["stdout"])
    return o["stdout"],{"artifactHash":sha(raw),"sourceHash":m["sourceHash"],"revision":m["revision"],"buildID":m["buildID"],
                        "exitCode":o["exitCode"],"stderrHex":"","elapsedMs":o["elapsedMs"],"peakKiB":o["peakKiB"],
                        "raw":out.relative_to(ROOT).as_posix(),"bytes":len(o["stdout"]),"stdoutHash":sha(o["stdout"])}


def main():
    started=perf_counter()
    results={}
    def stream(name,base):
        raw,results[name]=observe(base/name,name)
        return raw
    old=ROOT/"w5/artifacts/numeric"
    new=BASE/"artifacts/numeric"
    raw=stream("pairs",old)
    counts={k:[0,0,0] for k in ("add","sub","mul")}
    pos=0
    for a in range(256):
        for b in range(256):
            for ident,op in enumerate(counts,1):
                tag,num=expected(op,a,b,8)
                want=bytes((a,b,ident,ident if tag else 0,tag,num))
                need(raw[pos:pos+6]==want,"U8Mismatch",[a,b,op,want.hex(),raw[pos:pos+6].hex()])
                counts[op][tag]+=1
                pos+=6
    need(pos==len(raw),"Framing","pairs")
    results["pairs"].update(countsOkOverflowUnderflow=counts,operations=pos//6)
    raw=stream("first",old)
    frozen=parse((ROOT/"oracle/u8.json").read_bytes())
    for n in range(256):
        tag,num=expected("mul",n,2,8)
        site=1 if tag else 0
        if not tag:
            tag,num=expected("sub",num,1,8)
            site=2 if tag else 0
        e=frozen[n]["expected"]
        need(frozen[n]["n"]==n and e==({"ok":num} if not tag else {"err":("Overflow","Underflow")[tag-1],"at":("mul","sub")[site-1]}),
             "FrozenFirst",n)
        want=bytes((n,0,0,tag,num,n,1,site,tag,num))
        need(raw[n*10:n*10+10]==want,"FirstError",n)
    need(len(raw)==2560,"Framing","first")
    results["first"]["counts"]={"success":127,"underflowAtSubtract":1,"overflowAtMultiply":128}
    frozen=parse((ROOT/"oracle/u32.json").read_bytes())
    rows,cmps=cases()
    for name in ["words",*("sample"+str(i) for i in range(4))]:
        base=old if name=="words" else new
        raw=stream(name,base)
        if name=="words":
            pkg=parse((ROOT/"w5/examples/numeric/words.cj1").read_bytes())
            calls=next(d for d in pkg["modules"][0]["definitions"] if d["id"]=="main")["body"]["blocks"][0]["operations"]
            vectors=[]
            for call in calls:
                target=call["args"][0]["local"]
                values=[next(iter(v.values())) for v in call["args"][2][1:]]
                vectors.append((OPS[int(target.removeprefix("check"))-1],values))
            need(vectors[:len(frozen)]==[(v["op"],v["args"]) for v in frozen],"FrozenU32","order")
        else:
            i=int(name[-1])*20
            vectors=rows[i:i+20]
        need(len(raw)==36*len(vectors),"Framing",name)
        evidence=[]
        for i,(op,args) in enumerate(vectors):
            action=op.split(".")[1]
            tag,num=expected(action,args[0],args[1] if len(args)==2 else 0,32)
            ident=OPS.index(op)+1
            want=bytes([i,ident,ident if tag else 0,tag])+bytes(int(c) for c in format(num,"032b"))
            need(raw[36*i:36*i+36]==want,"U32Mismatch",[name,i,op,args])
            if name=="words" and i<len(frozen):
                val=frozen[i]["expected"]
                ref={"err":("Overflow","Underflow","OutOfRange")[tag-1]} if tag else {"ok":num}
                need(ref==(val if isinstance(val,dict) else {"ok":val}),"FrozenU32",i)
            evidence.append({"op":op,"args":args,"tag":tag,"word":num})
        results[name]["vectors"]=evidence
    raw=stream("comparisons",new)
    want=bytes(getattr(operator,op)(a,b) for op,a,b in cmps)
    second=bytes(getattr(operator,op)(a.to_bytes(4,"big"),b.to_bytes(4,"big")) for op,a,b in cmps)
    need(raw==want==second,"UnsignedComparison","native / integer / lexicographic")
    results["comparisons"]["vectors"]=cmps
    report={"status":"Accepted","seed":SEED,"elapsedMs":(perf_counter()-started)*1000,"programs":results}
    publish(BASE/"results/numeric.json",report)
    print(report["status"],counts,flush=True)


if __name__=="__main__":
    main()

