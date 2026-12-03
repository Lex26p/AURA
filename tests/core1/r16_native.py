"""Nine independent negative checks against a real structured object and its ELF."""
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import bootstrap
from allocation_link import LD_FLAGS
from consistency_machine import tool
from consistency_native import FILES, observe, verify
from frontend import Diagnostic
from publication import canonical, file_hash


def actual_faults(bundle,image,plan,typed,work):
    """Mutate native instructions; regenerate the object and ELF, independent of hashes."""
    trace=json.loads((bundle/FILES[0]).read_bytes())
    source=(bundle/"structured.s").read_text("ascii").splitlines()
    targets={f["id"]:f for f in plan["functions"]}
    reports=[]

    def locate(opcode):
        for fid,info in trace["functions"].items():
            for row in targets[fid]["operations"]:
                if row["opcode"]==opcode:
                    indices=[i-1 for a,b,owner in info["lines"] if owner==row["id"] for i in range(a,b)]
                    if indices:
                        yield info,row,indices

    def check(name,code,position,instruction,*,link=True):
        body=list(source)
        body[position]=instruction
        asm=work/"structured.s"
        obj=work/"structured.o"
        elf=work/"mutated-program"
        asm.write_bytes(("\n".join(body)+"\n").encode("ascii"))
        trace["assembly"]=file_hash(asm)
        tool(["as","--64",asm,"-o",obj])
        if link:
            tool(["ld",*LD_FLAGS,"-T",ROOT/"native/core1-compiler/allocation.ld",obj,
                  bundle/"structured-runtime.o","-o",elf])
        try:
            observe(work,plan,typed,elf if link else image,trace)
        except Diagnostic as exc:
            assert exc.code==code,(name,exc.code,exc.detail)
            reports.append({"fault":name,"assemblyBefore":source[position],"assemblyAfter":instruction,
                            "diagnostic":exc.code,"location":exc.detail,"relinked":link})
        else:
            raise AssertionError(("accepted substituted instruction",name))

    info,_,indices=next(locate("if"))
    at=next(i for i in indices if source[i].startswith("je "))
    check("conditional target","StageControlMismatch",at,"je "+info["trap"])
    info,row,indices=next((x for x in locate("call") if len(x[0]["calls"][x[1]["id"]][2])>=2))
    dest,base,_=info["calls"][row["id"]]
    at=next(i for i in indices if source[i]==f"leaq {base}(%rbp),%rsi")
    check("argument-table pointer","StageOperandMismatch",at,f"leaq {dest}(%rbp),%rsi")
    at=next(i for i in indices if source[i].startswith("call "))
    replacement=next(n for n in targets if n!=row["target"])
    check("wrong linked callee","StageRelocationMismatch",at,"call aura_place_"+replacement.encode("utf8").hex())
    check("unknown relocation symbol","StageSymbolMismatch",at,"call aura_r16_missing",link=False)
    return reports


def main():
    output=Path(sys.argv[1]).absolute() if len(sys.argv)>1 else ROOT/"build/core1/r16/qualification/physical/program"
    image=output.resolve(strict=True)
    bundle=image.parent/"ir"
    plan=json.loads((bundle/"semantic-plan.json").read_bytes())
    typed=json.loads((bundle/"sir.json").read_bytes())
    expected=verify(bundle,plan,typed,image)
    records=[]
    with tempfile.TemporaryDirectory(prefix="aura-native-negative-") as temp:
        work=Path(temp)
        for filename in (*FILES,"structured.o","structured.s"):
            shutil.copyfile(bundle/filename,work/filename)

        def case(number,code,artifact,alter):
            p,s=copy.deepcopy(plan),copy.deepcopy(typed)
            if artifact=="sir.json":
                alter(s)
            elif artifact=="structured.o":
                path=work/artifact
                path.write_bytes(alter(path.read_bytes()))
            else:
                path=work/artifact
                old=json.loads(path.read_bytes())
                alter(old)
                path.write_bytes(canonical(old))
            try:
                verify(work,p,s,image)
            except Diagnostic as exc:
                assert exc.code==code,(number,exc.code,exc.detail)
                records.append({"number":number,"artifact":artifact,"diagnostic":exc.code,"location":exc.detail})
            else:
                raise AssertionError(("accepted corruption",number))
            if artifact!="sir.json":
                shutil.copyfile(bundle/artifact,work/artifact)

        def change_type(s):
            f=next(f for f in s["functions"] if f["params"])
            f["params"][0][1]="U64" if f["params"][0][1]!="U64" else "USize"

        def change_layout(s):
            d=next(d for d in s["types"].values() if d.get("offsets"))
            d["offsets"][0]+=1

        def drop_edge(c):
            next(f["edges"] for f in c["functions"].values() if f["edges"]).pop()

        def misplace(m):
            calls=next(f["calls"] for f in m["functions"].values() if f["calls"])
            next(iter(calls.values()))[1]-=8

        def change_relocation(m):
            table=next(f["relocations"] for f in m["functions"].values() if f["relocations"])
            table[0][0]+=1

        case(11,"StageTypeMismatch","sir.json",change_type)
        case(12,"StageLayoutMismatch","sir.json",change_layout)
        case(13,"StageEffectMismatch",FILES[0],lambda m:m["effects"].pop(next(iter(m["effects"]))))
        case(14,"StageControlMismatch",FILES[1],drop_edge)
        case(15,"StageOperandMismatch",FILES[0],misplace)
        case(16,"StageABIMismatch","sir.json",lambda s:s["functions"][0].update(abi="sysv/1"))
        case(17,"StageRelocationMismatch",FILES[2],change_relocation)
        case(18,"StageSymbolMismatch",FILES[2],lambda m:next(iter(m["functions"].values())).update(symbol="missing"))
        case(19,"StageObjectMismatch","structured.o",lambda b:b[:-1]+bytes([b[-1]^0x80]))
        assert verify(work,plan,typed,image)==expected
        observed=actual_faults(bundle,image,plan,typed,work)
    evidence={"status":"Accepted","image":file_hash(image),"test":file_hash(Path(__file__)),
              "verified":expected,"refusals":records,"substitutedInstructions":observed}
    (ROOT/"evidence/core1/r16-native.json").write_bytes(canonical(evidence)+b"\n")
    print("Accepted verified native image and independent negative cases 11–19")


if __name__=="__main__":
    main()
