"""Exercise lifetime admission and native owner handoffs through the public Core1 CLI."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from allocation_package import verify_sources


def function(name,params,result,body,locals_=(),basis=None):
    row={"id":name,"params":params,"result":result,"locals":list(locals_),"body":body}
    if basis is not None:
        row["borrows"]=basis
    return row


def qualification():
    model=load(ROOT/"examples/memory-regions/project.cj1")
    model["project"].update(id="lifetimeQualification",entry="loans.main")
    n=lambda value:["as","USize",value]
    loan=lambda alias,t,base,start,count,body:["with.loan",alias,["loan",t,base,start,count],body]
    status=lambda op:["set","s",op]
    expect=lambda variant:["if",["is","s",variant],[["write",1]],[["write",0]]]
    locals_=[["data","Array<U64,4>"],["left","Pair"],["fd","FileOwner"],["item","Mapping"],
             ["out","Mapping"],["v","Vec<Mapping>"],["ticket","PendingRelease"],["s","RegionStatus"],
             ["p","Raw<U64>"],["got","U64"],["token","AddressToken"],["tag","StorageStatus"],
             ["variant","MaybeMapping"],["captured","AddressToken"],["vec","Vec<U64>"]]
    capture=lambda place:loan("word","Ref<U64>",place,0,1,[
        status(["raw.of","p","word"]),status(["raw.token","token","p"])])
    restore=lambda place:["raw.from","p",place,"token",1,1]
    main_body=[
        loan("a","Mut<U64>","data",0,2,[
            loan("b","Mut<U64>","data",16,2,[
                ["store.ref","a",1,31],["store.ref","b",1,47],
                loan("child","Mut<U64>","a",8,1,[["store.ref","child",0,53]]),
                ["write",["load.ref","a",1]],["write",["load.ref","b",1]]
            ])]),
        ["set","left.tail",61],
        ["with.loan","ret",["call","fromField","left"],[
            ["with.loan","next",["call","forward","ret"],[["write",["load.ref","next",0]]]]]],
        ["set","left.tail",67],["write","left.tail"],
        loan("stack","Mut<U64>","left.tail",0,1,[
            status(["raw.of","p","stack"]),expect("Ok"),status(["raw.write","p",79]),
            ["write",["load.ref","stack",0]],status(["raw.token","token","p"]),
            status(["raw.from","p","stack","token",1,3]),expect("Ok"),
            ["with.loan","safe",["loan.raw","Ref<U64>","stack","p",1],[["write",["load.ref","safe",0]]]],
            loan("readable","Ref<U64>","stack",0,1,[["set","captured",["call","childToken","readable"]],
                ["with.loan","returned",["call","registeredIdentity","readable"],[["write",["load.ref","returned",0]]]]]),
            status(["raw.from","p","stack","captured",1,1]),expect("Stale")
        ]),
        loan("again","Ref<U64>","left.tail",0,1,[
            status(["raw.from","p","again","token",1,1]),expect("Stale"),
            status(["raw.of","p","again"]),status(["raw.token","token","p"]),
            loan("independent","Ref<U64>","left.tail",0,1,[
                status(["raw.from","p","independent","token",1,1]),expect("Origin")
            ])]),
        ["do",["reserve","vec",n(1)]],["push","vec",83],
        loan("element","Mut<U64>","vec",0,1,[
            ["if",["is",["raw.of","p","element"],"Ok"],[status(["raw.write","p",89])],[["return",4]]],
            ["write",["load.ref","element",0]]]),
        ["drop","vec"],
        ["do",["region.provider",1]],status(["region.anon","item",4096,4096,3,0]),
        capture("item"),
        ["try.push","v","item","tag",[["return",3]],[status(restore("item")),expect("Ok")]],
        ["do",["region.provider",0]],
        ["try.push","v","item","tag",[
            ["with.elem","v",n(0),"accepted",[status(restore("accepted")),expect("Stale"),capture("accepted")]]
        ],[["write",0]]],
        ["set","out",["take","v",n(0)]],status(restore("out")),expect("Stale"),
        ["set","variant",["variant","MaybeMapping","Mapped",["move","out"]]],
        ["set","out",["take.variant","variant","Mapped"]],
        status(["region.close","out","ticket"]),expect("Ok"),
        ["return",0]]
    funcs=[
        function("borrowScalar",[["value","U64","mut"]],"Ref<U64>",
                 [["return",["loan","Ref<U64>","value",0,1]]]),
        function("registeredIdentity",[["src","Ref<U64>"]],"Ref<U64>",[
            ["do",["raw.of","p","src"]],["return","src"]],locals_=[["p","Raw<U64>"]]),
        function("childToken",[["src","Ref<U64>"]],"AddressToken",[
            loan("child","Ref<U64>","src",0,1,[
                ["do",["raw.of","p","child"]],["do",["raw.token","token","p"]],["return","token"]
            ])],locals_=[["p","Raw<U64>"],["token","AddressToken"]]),
        function("fromField",[["pair","Pair","mut"]],"Ref<U64>",[["return",["loan","Ref<U64>","pair.tail",0,1]]],basis="pair"),
        function("forward",[["v","Ref<U64>"]],"Ref<U64>",[["return","v"]]),
        function("unscoped",[["raw","Raw<U64>"]],"Unit",[["do",["raw.write","raw",1]],["return"]]),
        function("proxy",[["raw","Raw<U64>"]],"Unit",[["do",["call","unscoped","raw"]],["return"]]),
        function("main",[],"U64",main_body,locals_)
    ]
    module={"id":"loans","types":[{"id":"Pair","fields":[["head","U64"],["tail","U64"]]},
                                   {"id":"AnnotatedView","fields":[["reference","Ref<U64>"],["index","U64"]]},
                                   {"id":"MaybeMapping","variants":[["Empty","Unit"],["Mapped","Mapping"]]}],"functions":funcs}
    model["modules"]=[module]
    return model


def rejects(model):
    loan=lambda t,x,off=0,count=1:["loan",t,x,off,count]
    scope=lambda a,e,rows:["with.loan",a,e,rows]
    cases=[
        ("local-result","LocalReferenceEscape",None,function("local",[["base","Ref<U64>"]],"Ref<U64>",
          [["return",loan("Ref<U64>","tmp")]],locals_=[["tmp","U64"]])),
        ("copied-view-field","LocalReferenceEscape",None,function("badProjection",[["v","AnnotatedView"]],"Ref<U64>",
          [["return",["call","borrowScalar","v.index"]]],basis="v")),
        ("stored-reference","BorrowedLocalRequiresScope",[],None),
        ("active-close","ActiveRegionLoan",[scope("a",loan("Ref<U64>","item"),[["do",["region.close","item","ticket"]]])],None),
        ("double-move","UseAfterMove",[["set","out",["move","item"]],["set","out",["move","item"]]],None),
        ("read-after-move","UseAfterMove",[["set","out",["move","item"]],["do",["region.id","item"]]],None),
        ("overlap","OverlappingLoans",[scope("a",loan("Mut<U64>","data",0,2),[
          scope("b",loan("Mut<U64>","data",8),[])])],None),
        ("shared-write","ReadOnlyLoan",[scope("a",loan("Ref<U64>","data"),[["store.ref","a",0,1]])],None),
        ("stale-raw-save","ExpiredRawPointer",[scope("a",loan("Ref<U64>","item"),[["do",["raw.of","p","a"]]]),
           ["do",["raw.token","token","p"]]],None),
        ("expired-reference","ExpiredReference",[scope("a",loan("Ref<U64>","data"),[]),["do",["load.ref","a",0]]],None),
        ("transfer-borrowed","ActiveRegionLoan",[scope("a",loan("Ref<U64>","item"),[["set","out",["move","item"]]])],None),
        ("spent-ticket","PendingReleaseConsumed",[["set","s",["region.retry","ticket"]],
          ["if",["is","s","Ok"],[["do",["region.retry","ticket"]]],[]]],None),
        ("transitive-raw","RawEffectDuringLoan",[scope("a",loan("Ref<U64>","item"),[["do",["call","proxy","p"]]])],None),
        ("forged-mapped-owner","InvalidReferent",[scope("a",loan("Mut<FileOwner>","item"),[])],None),
        ("dynamic-alias","OverlappingLoans",[scope("a",loan("Mut<U64>","data"),[
          scope("b",loan("Mut<U64>","data","got"),[])])],None),
        ("suspended-parent","OverlappingLoans",[scope("a",loan("Mut<U64>","data"),[
          scope("b",loan("Ref<U64>","a"),[["store.ref","a",0,3]])])],None),
    ]
    for ident,code,body,extra in cases:
        bad=deepcopy(model)
        mod=bad["modules"][0]
        if extra:
            mod["functions"].append(extra)
        else:
            f=mod["functions"][-1]
            f["body"]=[*body,["return",0]]
            if ident=="stored-reference":
                f["locals"].append(["saved","Ref<U64>"])
        yield ident,code,bad


def main():
    model=qualification()
    with TemporaryDirectory() as tmp:
        source=Path(tmp)/"qualification.cj1"
        source.write_text(json.dumps(model))
        target=Path(tmp)/"program"
        def driver(*args):
            p=subprocess.run(["sh",ROOT/"aura",*args],capture_output=True,timeout=120)
            assert not p.stderr,p.stderr
            return p.returncode,json.loads(p.stdout)
        code,compiled=driver("build",source,"--output",target)
        assert code==0 and compiled["published"],compiled
        p=subprocess.run([target],capture_output=True,timeout=15)
        words=[v for v, in struct.iter_unpack("<Q",p.stdout)]
        assert p.returncode==0 and not p.stderr and words==[53,47,61,67,1,79,1,79,79,1,1,1,89,1,1,1,1],(p.returncode,p.stderr,words)
        def refuse(case):
            ident,wanted,bad=case
            path=Path(tmp)/(ident+".cj1")
            path.write_text(json.dumps(bad))
            code,result=driver("inspect",path)
            assert code==1 and result["diagnostics"][0]["code"]==wanted,(ident,wanted,result)
            return ident,wanted
        with ThreadPoolExecutor(max_workers=3) as pool:
            errors=dict(pool.map(refuse,rejects(model)))
        manifest=load(Path(str(target)+".manifest.json"))
        verify_sources([ROOT/"native/core1-compiler",ROOT/"tools",ROOT/"manifests",ROOT/"archive/core0-rc1/w5"],
                       manifest["hostSources"])
        linked=load(Path(str(target)+".build/runtime-link.json"))
        verify_sources([ROOT/"runtime",ROOT/"native/core1-compiler"],linked["sources"])
        receipt={"status":"Accepted","elf":sha(target),"buildID":compiled["buildID"],"words":words,"rejections":errors,
                 "test":sha(Path(__file__)),"lifetimeAnalyzer":manifest["hostSources"]["region_semantic.py"]}
        (ROOT/"evidence/core1/r13-lifetimes.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
        print("Accepted native return/reborrow, disjoint ranges, ownership epochs and",len(errors),"static refusals")


if __name__=="__main__":
    main()
