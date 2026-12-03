"""Compare source-level admission and the two scoped uses of one lexical alias."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from r15_atomics import cli, execute


def function(name,body,params=(),locals_=()):
    return {"id":name,"params":list(params),"locals":list(locals_),"result":"U64","body":body}


def program():
    model=load(ROOT/"examples/concurrency/atomic-places.cj1")
    module=model["modules"][0]
    module["mutexes"]=[{"id":k,"value":t} for k,t in [("byte","U8"),("wide","U64")]]
    byte=lambda x:["int","U8",str(x)]
    exits=[["return",0]]
    module["functions"]=[
        function("leaf",[["return",["atomic.load","publish.count","Acquire"]]],params=[["worker","U64"]]),
        function("user",[["return",["call","leaf",1]]]),
        function("main",[
            ["with.lock","publish.byte","n",[["set","n",byte(255)],
                ["if",["add.ok","n",byte(1)],[["return",41]],[]]]],
            ["with.lock","publish.wide","n",[["set","n",255],
                ["if",["not",["add.ok","n",1]],[["return",42]],[]]]],
            ["write",["call","user"]],*exits])]
    return model


def cases():
    base=program()
    # Apply one change to an admitted project. Refusal precedes lowering.
    def variant(label,code,body=None,locals_=(),alter=None):
        model=deepcopy(base)
        module=model["modules"][0]
        main=module["functions"][-1]
        if body is not None:
            main["body"]=[*body,["return",0]]
        main["locals"]=list(locals_)
        if alter is not None:
            alter(module)
        return label,code,model
    return [
        variant("01-unknown-type","UnknownType",locals_=[["x","MissingType"]]),
        variant("02-signature","CallArity",[["do",["call","leaf"]]]),
        variant("03-result","StructuredTypeMismatch",[["return",["int","I64","0"]]]),
        variant("04-match","NonExhaustiveMatch",[["match","s",[["Ok",[]]]]],locals_=[["s","RegionStatus"]]),
        variant("05-move","UseAfterMove",[["set","y",["move","x"]],["set","y",["move","x"]]],
                locals_=[["x","Mapping"],["y","Mapping"]]),
        variant("06-borrow","OverlappingLoans",[["with.loan","a",["loan","Mut<U64>","x",0,1],[
                ["with.loan","b",["loan","Ref<U64>","x",0,1],[]]]]],locals_=[["x","U64"]]),
        variant("07-effect","WorkerAffinity",[["do",["workers.run",2,"leaf"]]],
                alter=lambda m:m["functions"][0]["body"].insert(0,["write",1])),
        variant("08-order","AtomicOrder",[["do",["atomic.load","publish.count","Release"]]]),
        variant("09-send","NotSend",alter=lambda m:m.update(channels=[{"id":"bad","value":"Mapping"}])),
        variant("10-sync","NotSync",[["with.read","publish.owner","r",[]]],
                alter=lambda m:m["mutexes"].append({"id":"owner","value":"TransferOwner"}))]


def rejects(work):
    def inspect(case):
        label,code,model=case
        source=work/(label+".cj1")
        source.write_text(json.dumps(model))
        rc,report=cli("inspect",source)
        actual=report["diagnostics"][0]
        assert rc and actual["code"]==code,(label,report)
        return label,{"expected":code,"diagnostic":actual,"source":sha(source)}
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(inspect,cases()))


def main():
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        negative=rejects(work)
        source=work/"scopes.cj1"
        source.write_text(json.dumps(program()))
        out=work/"scope"
        rc,built=cli("build",source,"--output",out)
        assert rc==0 and built["published"],built
        observations=execute(out)
        assert observations==[0],observations
        products=Path(str(out)+".build")
        stored=load(products/"sir.json")
        main_plan=next(f for f in load(products/"semantic-plan.json")["functions"] if f["id"]=="main")
        assert main_plan["exprTypes"][json.dumps("n")]=="U64"
        fs={f["instance"]:f for f in stored["functions"]}
        rows=[op for op in fs["main"]["operations"] if op["opcode"]=="add.ok"]
        assert [[v["type"] for v in r["inputs"]] for r in rows]==[["U8","U8"],["U64","U64"]],rows
        assert rows[0]["id"]!=rows[1]["id"] and rows[0]["sourcePath"]!=rows[1]["sourcePath"]
        assert fs["user"]["directEffects"]==[] and fs["user"]["effects"]==["atomic"]
        call=next(o for o in fs["user"]["operations"] if o["opcode"]=="call")
        assert call["targetDefinition"]=="publish.leaf" and call["effects"]==["atomic"],call
        result={"status":"Accepted","sources":sha(source),"test":sha(Path(__file__)),"elf":sha(out),
                "buildID":built["buildID"],"negative":negative,"scopeDecisions":rows,
                "historicalShapeEntry":"U64","observed":observations,"call":call}
        (ROOT/"evidence/core1/r16-semantic.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print("Accepted ten admission refusals, nominal lexical operands and transitive call effects")


if __name__=="__main__":
    main()
