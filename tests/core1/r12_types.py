"""Exercise byte layouts, checked integers, multidimensional arrays and specialization via the public CLI."""
import json
from copy import deepcopy
import os
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT,load,sha

OUT=ROOT/"build/core1/r12/types"
E=ROOT/"evidence/core1"


def fn(name,params,result,body,locals_=()):
    return {"id":name,"params":params,"result":result,"locals":list(locals_),"body":body}


def model():
    base=load(ROOT/"examples/physical-memory/project.cj1")
    project=base["project"]
    project["id"]="dataQualification"
    project["entry"]="types.main"
    project["requires"].append({"id":"data-model","version":1})
    project["catalogs"]["data-model"]=1
    entries=load(ROOT/"examples/virtual-memory/entries.cj1")["types"]
    pte=next(t for t in entries if t["id"]=="PageEntry")
    mixed={"id":"Descriptor","layout":"C","fields":[["flags","U8"],["delta","I16"],["count","U32"],
                                                        ["entry","PageEntry"],["tags","Array<U8,3>"]]}
    explicit={"id":"Aligned","layout":{"size":24,"align":8,"offsets":[0,16]},"fields":[["a","U8"],["b","U64"]]}
    packed={"id":"Packed","layout":"packed","fields":[["a","U8"],["b","U64"]]}
    tagged={"id":"CellValue","variants":[["Absent","Unit"],["Entry","PageEntry"]]}
    extent="Array<Array<PageEntry,512>,9>"
    size=lambda x:["as","USize",x]
    u64=lambda x:["as","U64",x]
    i=lambda t,x:["int",t,str(x)]
    cases=[]
    expected=[]
    def number(expression,result):
        cases.append(["write",u64(expression)])
        expected.append(result)
    def boolean(expression,result):
        cases.append(["if",expression,[["write",1]],[["write",0]]])
        expected.append(int(result))
    number(["sizeof","Descriptor"],24)
    number(["alignof","Descriptor"],8)
    for field,offset in (("flags",0),("delta",2),("count",4),("entry",8),("tags",16)):
        number(["offsetof","Descriptor",field],offset)
    number(["sizeof",extent],36864)
    number(["sizeof","Packed"],9)
    number(["offsetof","Aligned","b"],16)
    cases.extend([["put","values",size(1),["variant","CellValue","Entry",["record","PageEntry",789]]],
                  ["set","p.b",27],["set","p.a",i("U8",95)]])
    number(["field",["payload",["get","values",size(1)],"Entry"],"bits"],789)
    boolean(["is",["get","values",size(0)],"Absent"],True)
    number("p.b",27)
    number("p.a",95)
    indexed=["at","pages",size(8)]
    cases+= [["put",indexed,size(511),["record","PageEntry",303]],["set","pages",["call","roundTrip","pages"]]]
    number(["field",["get",indexed,size(511)],"bits"],303)
    for t,bits,signed in (("U8",8,False),("U16",16,False),("U32",32,False),("U64",64,False),
                          ("USize",64,False),("I8",8,True),("I16",16,True),("I32",32,True),
                          ("I64",64,True),("ISize",64,True)):
        upper=(1<<(bits-int(signed)))-1
        lower=-(1<<(bits-1)) if signed else 0
        boolean(["add.ok",i(t,upper),i(t,1)],False)
        boolean(["sub.ok",i(t,lower),i(t,1)],False)
        boolean(["mul.ok",i(t,upper),i(t,2)],False)
        number(["+",i(t,3),i(t,4)],7)
        number(["bit.and",["bit.not",i(t,2)],i(t,7)],5)
        number(["bit.or",i(t,2),i(t,5)],7)
        number(["xor",i(t,2),i(t,5)],7)
        boolean(["<",i(t,lower),i(t,upper)],True)
        boolean(["==",["shr",i(t,-8 if signed else 8),i(t,1)],i(t,-4 if signed else 4)],True)
        boolean(["==",["shl",i(t,-2 if signed else 2),i(t,1)],i(t,-4 if signed else 4)],True)
        boolean(["==",["/",i(t,-7 if signed else 7),i(t,3)],i(t,-2 if signed else 2)],True)
        boolean(["==",["%",i(t,-7 if signed else 7),i(t,3)],i(t,-1 if signed else 1)],True)
    boolean(["as.ok","I8",128],False)
    boolean(["as.ok","U64",i("I16",-1)],False)
    number(["as","I16",["as","I8",127]],127)
    for ident,test in enumerate((
        ["get",indexed,size(512)],["as","I8",128],["+",i("I64",(1<<63)-1),i("I64",1)],
        ["/",i("I64",-(1<<63)),i("I64",-1)],["shr",i("U8",1),i("U8",8)],
        ["shl",i("I8",64),i("I8",1)],["%",i("I16",7),i("I16",0)]
    ),1):
        cases.insert(0,["if",["==","mode",ident],[["do",test]],[]])
    sample=fn("update",[["d","Descriptor","mut"]],"U64",[
        ["set","d.delta",["-","d.delta",i("I16",5)]],
        ["set","d.flags",["xor","d.flags",i("U8",3)]],["put","d.tags",size(1),i("U8",231)],
        ["set","d.entry.bits",["+","d.entry.bits",9]],["return",["as","U64","d.count"]]])
    large=fn("roundTrip",[["p",extent]],extent,[["return","p"]])
    main=fn("main",[],"U64",[["set","mode",["read"]],*cases,["return",0]],
            [["mode","U64"],["pages",extent],["p","Packed"],["values","Array<CellValue,3>"]])
    base["modules"]=[{"id":"types","types":[pte,mixed,explicit,packed,tagged],"functions":[main,sample,large]}]
    return base,expected


def build(project,image,env=None,refusal=None):
    inp=OUT/"source.cj1"
    inp.write_text(json.dumps(project))
    p=subprocess.run(["sh",ROOT/"aura","build",inp,"--output",image],capture_output=True,env=env,timeout=120)
    result=json.loads(p.stdout)
    if refusal is None:
        assert result["published"] and p.returncode==0,result
    else:
        assert p.returncode==1 and not result["published"] and result["diagnostics"][0]["code"]==refusal,result
    return result


def c_interop(image):
    ir=Path(str(image)+".build")
    header=OUT/"layout_probe.c"
    symbol="aura_place_"+b"update".hex()
    source="""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
typedef struct { uint64_t bits; } PageEntry;
typedef struct { uint8_t flags; int16_t delta; uint32_t count; PageEntry entry; uint8_t tags[3]; } Descriptor;
extern void update(uint64_t *, void **) __asm__("SYMBOL");
int main(void) {
    Descriptor d={0xa7,-325,0xbeef0251,{0x1020304050608000},{5,7,9}};
    void *args[]={&d};
    uint64_t out=0;
    update(&out,args);
    if (out!=0xbeef0251 || d.delta!=-330 || d.flags!=0xa4 || d.tags[0]!=5 ||
        d.tags[1]!=231 || d.tags[2]!=9 || d.entry.bits!=0x1020304050608009) return 1;
    printf("%zu %zu %zu %zu %zu %zu %zu",sizeof d,_Alignof(Descriptor),offsetof(Descriptor,flags),
           offsetof(Descriptor,delta),offsetof(Descriptor,count),offsetof(Descriptor,entry),offsetof(Descriptor,tags));
    return 0;
}
"""
    header.write_text(source.replace("SYMBOL",symbol))
    obj=OUT/"r12-interop.o"
    subprocess.run(["objcopy","--redefine-sym","_start=aura_test_start",ir/"structured.o",obj],check=True)
    probe=OUT/"c-layout"
    subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-no-pie",header,obj,ir/"structured-runtime.o","-o",probe],check=True)
    data=subprocess.check_output([probe]).decode()
    assert data=="24 8 0 2 4 8 16",data
    return {"probe":sha(probe),"cLayout":list(map(int,data.split())),"applicationObject":sha(ir/"structured.o"),"exit":0}


def specializations(base):
    generic=fn("width",[],"USize",[["return",["sizeof","T"]]])
    generic["typeParams"]=["T"]
    names=[f"Cell{n}" for n in range(260)]
    body=[["write",["as","U64",["apply","width",[n],[]]]] for n in [*names,names[0]]]
    base["modules"]=[{"id":"types","types":[{"id":n,"fields":[["x","U8"]]} for n in names],
                      "functions":[fn("main",[],"U64",[*body,["return",0]]),generic]}]
    image=OUT/"instances"
    accepted=build(base,image)
    assert subprocess.check_output([image])==struct.pack("<261Q",*([1]*261))
    plan=load(Path(str(image)+".build/semantic-plan.json"))
    assert len(plan["specializations"])==260
    build(base,image,{**os.environ,"AURA_MAX_SPECIALIZATIONS":"256"},"SpecializationLimit")
    assert sha(image)==accepted["artifactHash"]
    return {"instances":260,"calls":261,"elf":sha(image),"explicitBudgetRefusal":"SpecializationLimit"}


def static_errors(source,image):
    results={}
    for case,code in (("mixed","StructuredTypeMismatch"),("too-wide","IntegerRange"),
                      ("no-float-profile","UnknownType"),("invalid-layout","LayoutAlignment"),
                      ("packed-reference","UnalignedBorrow"),("array-overflow","LayoutOverflow"),
                      ("array-identity","StructuredTypeMismatch")):
        model=deepcopy(source)
        module=model["modules"][0]
        main=module["functions"][0]
        if case=="mixed":
            main["body"].insert(0,["do",["+",["int","I32","1"],["int","U32","1"]]])
        elif case=="too-wide":
            main["body"].insert(0,["do",["int","I16","32768"]])
        elif case=="no-float-profile":
            main["locals"].append(["floatValue","F64"])
        elif case=="invalid-layout":
            module["types"][2]["layout"]["offsets"][1]=9
        elif case=="array-overflow":
            main["locals"].append(["huge","Array<PageEntry,9223372036854775807>"])
        elif case=="array-identity":
            main["locals"] += [["left","Array<U8,2>"],["right","Array<U8,3>"]]
            main["body"].insert(0,["set","left","right"])
        else:
            module["functions"].append(fn("ref",[["x","U64","mut"]],"Unit",[["return"]]))
            main["body"].insert(0,["do",["call","ref","p.b"]])
        result=build(model,image,refusal=code)
        results[case]=result["diagnostics"][0]["code"]
    return results


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    inp,expected=model()
    image=OUT/"numeric"
    accepted=build(inp,image)
    zero=subprocess.run([image],input=struct.pack("<Q",0),capture_output=True)
    assert zero.returncode==0 and not zero.stderr
    assert list(x[0] for x in struct.iter_unpack("<Q",zero.stdout))==expected
    failures=[]
    for mode in range(1,8):
        child=subprocess.run([image],input=struct.pack("<Q",mode),capture_output=True)
        assert child.returncode==70 and not child.stdout and not child.stderr,(mode,child)
        failures.append(child.returncode)
    abi=c_interop(image)
    refused=static_errors(inp,image)
    assert sha(image)==accepted["artifactHash"]
    result={"status":"Accepted","numericOutputs":len(expected),"elf":sha(image),"buildID":accepted["buildID"],
            "staticRefusals":refused,
            "traps":failures,"nativeC":abi,"aggregateBytes":36864,"specialization":specializations(inp)}
    (E/"r12-types.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(expected),"checked results, C ABI memory round trip, 260 distinct specializations",flush=True)


if __name__=="__main__":
    main()
