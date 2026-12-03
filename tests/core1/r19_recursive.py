"""Qualify parameterized user types and a recursive Linux region-tree through Core1."""
from copy import deepcopy
import ctypes
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from allocation_package import canonical
from r16_suite import EVIDENCE, ROOT, cli, load, sha
from r19_products import archive

SOURCE=ROOT/"examples/memory-regions/tree-project.cj1"
OUT=ROOT/"build/core1/r19/q3"


def observe(image,words,expected,code=0):
    raw=b"".join(struct.pack("<Q",n) for n in words)
    result=subprocess.run([image],input=raw,capture_output=True,timeout=15)
    out=[n for n, in struct.iter_unpack("<Q",result.stdout)]
    assert (out,result.returncode,result.stderr)==(expected,code,b""),(words,out,result.returncode,result.stderr)
    return {"input":words,"expected":expected,"output":out,"exit":code}


def resource_pages(image):
    def anonymous(pid):
        pages=set()
        for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
            parts=line.split()
            if len(parts)==5 and parts[1]=="rw-p":
                a,b=(int(s,16) for s in parts[0].split("-"))
                pages.update(range(a,b,4096))
        return pages
    with subprocess.Popen([image],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
        def send(word):
            child.stdin.write(struct.pack("<Q",word))
            child.stdin.flush()
        states=[]
        counts=[]
        send(4)
        for _ in range(3):
            raw=child.stdout.read(8)
            assert len(raw)==8,(child.poll(),raw)
            counts.append(struct.unpack("<Q",raw)[0])
            states.append(anonymous(child.pid))
            send(0)
        assert child.wait(timeout=10)==0 and not child.stderr.read()
        added=states[1]-states[0]
        assert len(added)==3 and states[0]==states[2] and not states[0]-states[1],counts
        assert counts==[0,3,0],counts
        return {"live":counts,"mappedPages":len(added),"removedSamePages":len(added-states[2]),"exit":0}


def main():
    OUT.mkdir(parents=True,exist_ok=True)
    image=OUT/"program"
    built=cli("build",SOURCE,"--output",image)
    verified=cli("verify",image,"--source",SOURCE,"--build-id",built["buildID"])
    plan=load(Path(str(image)+".build")/"semantic-plan.json")
    def c_node(value):
        class Link(ctypes.Structure):
            _fields_=[("origin",ctypes.c_uint64),("generation",ctypes.c_uint64),("slot",ctypes.c_uint64)]
        class Node(ctypes.Structure):
            _fields_=[("value",value),("left",Link),("right",Link)]
        return [ctypes.sizeof(Node),ctypes.alignment(Node),Node.left.offset,Node.right.offset]
    layouts={}
    for t,ctype in [("Node<U64>",ctypes.c_uint64),("Node<Array<U64,2>>",ctypes.c_uint64*2),("Node<Mapping>",ctypes.c_uint64)]:
        actual=plan["types"][t]
        expect=c_node(ctype)
        assert [actual["size"],actual["align"],*actual["offsets"][1:]]==expect
        assert actual["origin"]=="nodes.Node" and actual["copy"]==(t!="Node<Mapping>")
        layouts[t]={"size":expect[0],"align":expect[1],"offsets":actual["offsets"],"typeID":actual["typeID"],"copy":actual["copy"]}
    assert len({r["typeID"] for r in layouts.values()})==3
    small,large=layouts["Node<U64>"],layouts["Node<Array<U64,2>>"]
    outcomes=[observe(image,[0],[0,0]),observe(image,[1],[1,4]),observe(image,[2],[3,12]),observe(image,[8],[23]),
              observe(image,[3,16],[16,sum(range(1,17))]),observe(image,[3,17],[],2),observe(image,[9],[72,8]),
              observe(image,[7],[small["size"],small["align"],small["offsets"][1],large["size"],large["offsets"][1]])]
    fn=next(f for f in plan["functions"] if f["id"]=="walk")
    assert sum(op.get("target")=="walk" for op in fn["operations"])==2
    negative={"wrongOrigin":observe(image,[5],[],70),"staleGeneration":observe(image,[6],[],70)}
    assert plan["types"]["Raw<PointerNode<U64>>"]["kind"]=="raw"
    resources=resource_pages(image)
    project=load(SOURCE)
    project["modules"]=[load(SOURCE.parent/m["source"]) for m in project["modules"]]
    def declaration(model,ident):
        return next(fn for mod in model["modules"] for fn in mod["functions"] if fn["id"]==ident)
    def reject(label,model,code):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"entry.cj1"
            dest=Path(tmp)/"invalid"
            path.write_bytes(canonical(model))
            proc=subprocess.run(["sh",ROOT/"aura","build",path,"--output",dest],capture_output=True,timeout=100)
            data=json.loads(proc.stdout)
            cause=data["diagnostics"][0]
            assert proc.returncode and cause["code"]==code and not dest.exists(),(label,data)
            negative[label]={"code":code,"diagnostic":cause,"published":False}
    invalid=deepcopy(project)
    invalid["modules"][0]["types"][0]["fields"][1][1]="Node<T>"
    reject("inlineCycle",invalid,"RecursiveValueLayout")
    invalid=deepcopy(project)
    invalid["modules"][0]["types"].extend([
        {"id":"First","typeParams":["T"],"fields":[["field","Second<T>"]]},
        {"id":"Second","typeParams":["T"],"variants":[["Tail","Array<First<T>,2>"]]}])
    reject("unusedMutualInlineCycle",invalid,"RecursiveValueLayout")
    invalid=deepcopy(project)
    invalid["modules"][0]["functions"][-1]["params"][1][1]="Descriptor<Node<U8>>"
    reject("wrongTargetType",invalid,"StructuredTypeMismatch")
    invalid=deepcopy(project)
    declaration(invalid,"claimNode")["body"][0][1][-1]="owner"
    reject("copyOwner",invalid,"OwnerCopy")
    invalid=deepcopy(project)
    declaration(invalid,"claimNode")["params"][0][1]="Node<Mapping,U64>"
    reject("wrongSpecialization",invalid,"TypeArity")
    invalid=deepcopy(project)
    dest=invalid["modules"][1]["functions"][1]["body"]
    pos=dest.index(["drop","bank"])
    dest.insert(pos,["drop","bank"])
    reject("doubleDrop",invalid,"UseAfterMove")
    invalid=deepcopy(project)
    invalid["modules"][0]["functions"][-1]["body"].insert(0,["do",["member","bank","authority"]])
    reject("opaqueBankAuthority",invalid,"OpaqueBank")
    sys.path.insert(0,str(ROOT/"native/core1-compiler"))
    import cli as driver
    import bootstrap
    from ai_incremental import analyze
    old,cache,_=analyze(project)
    edited=deepcopy(project)
    replacement=deepcopy(declaration(edited,"octet"))
    replacement["id"]="nextOctet"
    edited["modules"][0]["functions"].append(replacement)
    def change_witness(obj):
        if isinstance(obj,list):
            if obj[:4]==["apply","weight",["U8"],["octet"]]:
                obj[3]=["nextOctet"]
            else:
                for item in obj:
                    change_witness(item)
    change_witness(declaration(edited,"main")["body"])
    new,_,stats=analyze(edited,cache=cache,expected_cache=cache["seal"])
    kept=set(old["specializations"])&set(new["specializations"])
    assert len(kept)==1 and kept==set(stats["specializations"]["reused"]) and len(stats["specializations"]["removed"])==1
    assert len(stats["specializations"]["analyzed"])==1
    other=deepcopy(project)
    # Edit only the narrow caller and its concrete witness. The U64 call
    # remains reachable from walk through exactly the same generic instance.
    main_fn=declaration(other,"main")
    next(local for local in main_fn["locals"] if local[0]=="small")[1]="Node<U16>"
    half=deepcopy(declaration(other,"octet"))
    half["id"]="halfword"
    half["params"][0][1]="U16"
    other["modules"][0]["functions"].append(half)
    narrow=next(op for op in main_fn["body"] if op[:2]==["if",["==","mode",8]])[2]
    narrow[0][2][1]="U16"
    narrow[1][1][2:4]=[["U16"],["halfword"]]
    revised,_,arg_stats=analyze(other,cache=cache,expected_cache=cache["seal"])
    assert kept==set(old["specializations"])&set(revised["specializations"])
    changed=arg_stats["specializations"]
    assert kept==set(changed["reused"]) and len(changed["removed"])==len(changed["analyzed"])==1
    receipt={"format":"AURA.Core1.RecursiveQualification/1","status":"Accepted","source":str(SOURCE.relative_to(ROOT)),
             "sources":{p.name:sha(p) for p in (SOURCE,SOURCE.parent/"tree-node.cj1",SOURCE.parent/"tree.cj1")},
             "profile":project["project"]["requires"],"sourceHash":load(Path(built["manifest"]))["sourceHash"],"buildID":built["buildID"],
             "elf":sha(image),"verified":verified,"layouts":layouts,"runs":outcomes,"resourceRun":resources,
             "negative":negative,"specializations":plan["specializations"],"witnessChange":stats["specializations"],
             "typeArgumentChange":changed,
             "recursiveSites":2,"test":sha(Path(__file__)),"archive":archive("q3",SOURCE,image)}
    (EVIDENCE/"r19-recursive.json").write_bytes(canonical(receipt)+b"\n")
    print("Accepted recursive tree, typed descriptors, owner teardown and independent layout")


if __name__=="__main__":
    main()
