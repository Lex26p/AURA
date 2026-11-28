"""Black-box W1 acceptance scenarios; execute in Ubuntu WSL2 from the project root."""
import argparse
import copy
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from w1 import frontend as api
from w1.testdata import VERTICAL, external, publish, reseal_snapshot, sample, seal
from w1.wire import BASELINE, LIMIT, ROOT, Failure, cj1, verify_baseline
from jsonschema import Draft202012Validator

CLI=[sys.executable,"-B",str(ROOT/"w1/aura.py"),"frontend"]
SCHEMA=Draft202012Validator(cj1.data("schemas/diagnostic.json"))


def expect(code,fn, **context):
    try: fn()
    except Failure as e:
        assert e.item["code"]==code,(code,e.report())
        assert SCHEMA.is_valid(e.item),e.report()
        assert e.report()["severity"]=="error" and e.report()["reason"]
        assert all(e.item.get(k)==v for k,v in context.items()),e.report()
        return e.item
    raise AssertionError("expected diagnostic "+code)


def eq(actual,expected):
    assert actual==expected,(str(actual)[:300],str(expected)[:300])
    return True


def put_package(tmp,pkg):
    dest=tmp/"input.cj1"
    dest.write_bytes(cj1.encode(pkg))
    return dest


def load_pkg(tmp,pkg):
    return api.load(put_package(tmp,pkg),revision=pkg["revisionID"])


def nodefile(folder,key):
    return folder/"objects"/(key[7:]+".cj1")


def scenarios(tmp,run):
    pkg=copy.deepcopy(VERTICAL)
    gold=ROOT/"oracle/vertical.cj1"; rev=pkg["revisionID"]
    old=lambda: api.load(gold,revision=rev)
    legacy=ROOT/"fixtures/legacy034/manifest.json"
    mh=cj1.data("manifests/baseline.json")["files"]["fixtures/legacy034/manifest.json"]
    b0=lambda:api.load(legacy,manifest_hash=mh)
    r=run("P01","load canonical program",old)
    model=r.model()
    run("P02","math and app",lambda:eq(r.inspect()["resolvedModules"],[["bootstrap","math"],["bootstrap","app"]]))
    run("P03","direct import route",lambda:eq(model["importGraph"]["edges"][0],{
        "binding":"i0","definition":"math.bump","from":["bootstrap","app"],"to":["bootstrap","math"],
        "kind":"directImport","slot":"math.bump","view":"public"}))
    run("P04","public definition",lambda:eq(sorted(x["definition"] for x in model["exportIndex"]),["app.sample","math.bump"]))
    def rename():
        v=copy.deepcopy(pkg)
        m,a=v["modules"]
        m["definitions"][0]["name"]="new display"
        a["imports"][0]["interface"]=cj1.digest("interface",cj1.public_view(m,"public","bootstrap"))
        result=load_pkg(tmp,seal(v))
        assert result.revision!=rev and result.model()["resolvedDefinitions"]==model["resolvedDefinitions"]
    run("P05","rename preserves DefID",rename)
    new=sample()
    def shuffle():
        first=load_pkg(tmp,new)
        eq(api.load(ROOT/"w1/example.cj1",revision=new["revisionID"]).export_result(),first.export_result())
        flip=copy.deepcopy(new); flip["modules"].reverse()
        for m in flip["modules"]: m["definitions"].reverse(); m["exports"].reverse()
        assert load_pkg(tmp,flip).export_result()==first.export_result()
        return first
    general=run("P06","new project, stable graph and declaration order",shuffle)
    store=tmp/"store"; publish(store,pkg)
    run("P07","capture revision/root/generation",lambda:eq((api.pin(store).revision,api.pin(store).root,api.pin(store).generation),
                                                          (rev,pkg["revision"]["root"],1)))
    run("P08","native034 adapter",lambda:eq(b0().revision,rev))
    run("P09","two input formats byte-identical",lambda:eq(b0().export_result(),r.export_result()))
    run("P10","repeat detached load",lambda:eq(old().export_result(),r.export_result()))
    def cli(args,**kw):
        return subprocess.run(CLI+args,check=True,capture_output=True,**kw).stdout
    run("P11","CLI export",lambda:eq(cli(["export",str(gold),"--revision",rev]),r.export_result()))
    def fresh():
        stores=[tmp/"forward",tmp/"reverse"]
        for i,s in enumerate(stores): publish(s,new,reverse=bool(i))
        outputs=[cli(["export",str(s)],cwd=tmp,env=dict(os.environ,PYTHONHASHSEED=str(23+i))) for i,s in enumerate(stores)]
        assert outputs[0]==outputs[1]
        return {"digest":cj1.sha(outputs[0]),"processes":2,"generation":1}
    run("D01","clean processes; shuffled files and hash seeds",fresh)
    def other_inputs():
        for base in ("numeric","piecewise"):
            v=cj1.data("fixtures/positive/"+base+".json")
            assert load_pkg(tmp,v).revision==v["revisionID"]
        for i in range(5):
            v=sample(); v["modules"][1]["id"]="station"+str(i)
            v["modules"][0]["definitions"][-1]["name"]="label"+str(99-i)
            assert len(load_pkg(tmp,seal(v)).model()["resolvedModules"])==3
    run("P12","two further W0 models and five new revisions",other_inputs)
    lib,consumer=external()
    def multirev():
        loc=tmp/"closure"; publish(loc,lib); publish(loc,consumer)
        m=api.load(loc).model()
        eq(m["resolvedModules"],[["library","geometry"],["survey","consumer"]])
        eq({p["revisionID"] for p in m["packages"]},{consumer["revisionID"],lib["revisionID"]})
    run("P13","external lock closure",multirev)
    def readonly():
        m=r.model(); m["packages"].clear()
        assert r.model()["packages"]
        try: r.project="different"
        except AttributeError: return
        assert False,"mutable result"
    run("P14","immutable result for W2",readonly)
    def views():
        inp=put_package(tmp,new)
        raw=cli(["export",str(inp),"--revision",new["revisionID"],"--view","geometry","api"])
        view=tmp/"view.cj1"; view.write_bytes(raw)
        expected=cj1.digest("interface",cj1.public_view(new["modules"][0],"api","survey"))
        inp.unlink()
        actual=json.loads(cli(["inspect",str(view),"--interface-hash",expected]))
        assert all("body" not in s["definition"] for s in actual["slots"])
        eq(cj1.encode(actual),raw)
    run("P15","only pinned interface bytes needed for projection query",views)
    def commands():
        for action in ("check","inspect","resolve"):
            reply=json.loads(cli([action,str(gold),"--revision",rev]))
            eq(reply["revision"],rev)
        proc=subprocess.run(CLI+["check",str(gold),"--revision","sha256:"+"0"*64],capture_output=True)
        assert proc.returncode==1 and proc.stdout==b"" and json.loads(proc.stderr)["diagnostic"]["code"]=="SnapshotChanged"
    run("P16","all CLI actions and structured CLI failure",commands)
    def defer():
        v=copy.deepcopy(pkg)
        v["modules"][1]["definitions"][0]["body"]["blocks"][0]["operations"][0]["args"][2]=[{"u32":88}]
        assert load_pkg(tmp,seal(v)).inspect()["status"]=="StructurallyValid"
    run("P17","W2 type compatibility stays deferred",defer)

    def mut(id,name,code,edit,base=pkg,context=None):
        def test():
            v=copy.deepcopy(base); edit(v)
            return expect(code,lambda:load_pkg(tmp,seal(v)),**(context or {}))
        run(id,name,test)
    def mathops(v):return v["modules"][0]["definitions"][0]["body"]["blocks"][0]["operations"]
    def call(v):return v["modules"][1]["definitions"][0]["body"]["blocks"][0]["operations"][0]
    mut("N01","duplicate NodeID","DuplicateID",lambda v:mathops(v)[1].update(id="m1"),
        context={"node":"m1","module":"math","definition":"math.bump"})
    def rawcase(id,name,raw,code):
        def trial():
            p=tmp/"bad.cj1"; p.write_bytes(raw)
            return expect(code,lambda:api.load(p,revision=rev))
        run(id,name,trial)
    rawcase("N02","duplicate CJ1 key",b'{"x":0,"x":1}',"DuplicateKey")
    def store_failure(id,name,code,edit):
        def trial():
            folder=tmp/id; publish(folder,pkg); pinned=api.pin(folder)
            edit(folder)
            return expect(code,lambda:api.resolve(pinned))
        run(id,name,trial)
    h=pkg["snapshot"]["records"][0]["hash"]
    store_failure("N03","missing pinned module","MissingObject",lambda s:nodefile(s,h).unlink())
    def root_mismatch():
        s=tmp/"wrong-root"; head=publish(s,pkg)
        (s/"HEAD").write_bytes(cj1.wire(dict(head,root="sha256:"+"1"*64)))
        return expect("InvalidSnapshot",lambda:api.load(s))
    run("N04","wrong SnapshotRoot",root_mismatch)
    run("N05","wrong artifact digest",lambda:expect("Integrity",lambda:api.load(legacy,manifest_hash="sha256:"+"1"*64)))
    mut("N06","missing provider ModuleID","MissingTarget",lambda v:v["modules"][1]["imports"][0].update(provider="absent"))
    mut("N07","missing export DefID","MissingTarget",lambda v:v["modules"][0]["exports"][0].update(target="absent"))
    mut("N08","private export","PrivateAccess",lambda v:v["modules"][0]["definitions"][0].update(visibility="private"))
    mut("N09","call without declared import","MissingImport",lambda v:v["modules"][1].update(imports=[]))
    def wrong_kind(v):
        f=v["modules"][2]["definitions"][0]
        f["body"]["blocks"][0]["operations"][1]["args"][0]={"binding":"b.pair"}
    mut("N10","call resolves to record","InvalidReference",wrong_kind,new)
    def cycle(v):
        m,a=v["modules"]
        m["imports"]=[{"id":"back","provider":"app","slot":"app.sample","view":"public","interface":"sha256:"+"0"*64,
                        "expected":{"module":"app","def":"app.sample"}}]
    mut("N11","import dependency cycle","ModuleCycle",cycle)
    def ownership(v):
        m,a=v["modules"]; m["parent"]=a["id"]; a["parent"]=m["id"]
    mut("N12","ownership cycle","InvalidOwnershipTree",ownership)
    mut("N13","unknown schema version","UnsupportedSchema",lambda v:v["project"].update(schema=9))
    mut("N14","unknown opcode","UnknownRequiredOp",lambda v:mathops(v)[0].update(op="new.op"),context={"node":"m1"})
    mut("N15","Mod/2 rejected","UnsupportedProfile",lambda v:v["project"].update(modules="Mod/2"))
    run("N16","untyped frontend034 historical only",lambda:expect("HistoricalOnly",lambda:api.load(ROOT/"fixtures/historical034/manifest.json")))
    rawcase("N17","CJ1 nesting limit",b"["*65+b"]"*65,"ResourceLimit")
    r2=copy.deepcopy(pkg)
    mathops(r2)[1]["args"][1]={"u8":2}
    r2=seal(r2,"changeConstant",[rev])
    def changed():
        folder=tmp/"concurrent";publish(folder,pkg,7)
        pinned=api.pin(folder,revision=rev)
        publish(folder,r2,8)
        done=api.resolve(pinned); other=api.load(folder)
        eq((done.revision,done.generation),(rev,7)); eq((other.revision,other.generation),(r2["revisionID"],8))
        eq(done.model()["packages"],old().model()["packages"])
        amount=lambda out:next(m for m in out.model()["packages"][0]["modules"] if m["id"]=="math")["definitions"][0]["body"]["blocks"][0]["operations"][1]["args"][1]
        eq((amount(done),amount(other)),({"u8":1},{"u8":2}))
        return {"R1":rev,"R2":r2["revisionID"],"values":[1,2],"generations":[7,8]}
    run("D02","pin R1; publish R2; fetch dependencies from R1",changed)
    run("N18","new HEAD cannot impersonate requested R1",lambda:expect("SnapshotChanged",lambda:api.load(tmp/"concurrent",revision=rev)))
    def corrupt(s):
        path=nodefile(s,h); path.write_bytes(path.read_bytes()+b" ")
    store_failure("N19","pinned module changed after pin","Integrity",corrupt)
    def mixed(s):
        other=r2["modules"][0]
        nodefile(s,h).write_bytes(cj1.encode({"kind":"module","owner":"bootstrap","value":other}))
    store_failure("N20","object from R2 placed under R1 key","Integrity",mixed)
    rawcase("N21","noncanonical whitespace",gold.read_bytes()+b"\n","InvalidCJ1")
    rawcase("N22","invalid UTF-8",b'"\xff"',"InvalidCJ1")
    rawcase("N23","invalid integer lexical form",b'{"x":-0}',"InvalidCJ1")
    rawcase("N24","isolated Unicode surrogate",br'"\ud800"',"InvalidCJ1")
    mut("N25","closed export slot","ClosedExport",lambda v:v["modules"][1]["imports"][0].update(slot="guessByName"))
    mut("N26","consumer pinned wrong interface","ContractMismatch",lambda v:v["modules"][1]["imports"][0].update(interface="sha256:"+"0"*64))
    mut("N27","foreign node from another function","MissingTarget",lambda v:mathops(v)[1]["args"].__setitem__(0,{"node":"a1","slot":0}))
    mut("N28","incorrect field owner","BadField",lambda v:v["modules"][0]["definitions"][3]["body"]["blocks"][0]["operations"][0]["args"].__setitem__(1,"different"),new)
    mut("N29","unknown region in effect","MissingTarget",lambda v:v["modules"][1]["definitions"][0]["body"]["contract"]["effects"][0].update(region="ghost"))
    mut("N30","opcode version","UnknownRequiredOp",lambda v:mathops(v)[0].update(version=2))
    mut("N31","terminator used as instruction","BadTerminator",lambda v:mathops(v)[0].update(op="return"))
    def tomb():
        v=copy.deepcopy(pkg); v["snapshot"]["identities"][0]["live"]=False
        return expect("InvalidSnapshot",lambda:load_pkg(tmp,reseal_snapshot(v)))
    run("N32","tombstone in active closure",tomb)
    def locked():
        bad=copy.deepcopy(consumer); bad["snapshot"]["locks"][0]["slot"]="elsewhere"; bad=reseal_snapshot(bad)
        folder=tmp/"badlock"; publish(folder,lib); publish(folder,bad)
        return expect("ContractMismatch",lambda:api.load(folder))
    run("N33","external slot differs from lock",locked)
    run("N34","independent detached revision required",lambda:expect("InvalidManifest",lambda:api.load(gold)))
    def missblock(v):
        v["modules"][0]["definitions"][0]["body"]["entry"]="absent"
    mut("N35","missing BlockID","BadTarget",missblock)
    mut("N36","invalid node output slot","Schema",lambda v:mathops(v)[1]["args"][0].update(slot=1))
    def baseline_corpus():
        from corpus import apply_patch
        outcomes={}
        for case in cj1.data("fixtures/negative/cases.json"):
            if case["base"] not in ("vertical","numeric"): continue
            v=cj1.data("fixtures/positive/"+case["base"]+".json")
            apply_patch(v,case["input"])
            if case["id"] in ("N05","N07","N08","N09","N16"):
                # Isolate the W2 obligation from an independently stale import hash.
                m,a=v["modules"]
                a["imports"][0]["interface"]=cj1.digest("interface",cj1.public_view(m,"public",v["project"]["id"]))
                outcomes[case["id"]]=load_pkg(tmp,seal(v)).inspect()["status"]
            else:
                outcomes[case["id"]]=expect(case["diagnostic"],lambda:load_pkg(tmp,seal(v)))["code"]
        return outcomes
    run("B01","original sealed W0 mutations routed to appropriate stage",baseline_corpus)
    def size_limit():
        p=tmp/"oversize.cj1"
        with p.open("wb") as file: file.truncate(LIMIT["maxDocumentBytes"]+1)
        return expect("ResourceLimit",lambda:api.load(p,revision=rev))
    run("N37","oversized file rejected before reading contents",size_limit)
    def delete_after_head():
        folder=tmp/"noFallback";publish(folder,pkg);p=api.pin(folder);publish(folder,r2,2)
        nodefile(folder,h).unlink()
        return expect("MissingObject",lambda:api.resolve(p))
    run("N38","missing pinned data cannot fall back to newer HEAD",delete_after_head)
    def late_field(v):
        geo,_,client=v["modules"]
        f=geo["definitions"][3]
        secret={"nominal":{"module":"geometry","def":"unrelated"}}
        f["body"]["contract"]["result"]=secret
        client["definitions"][0]["body"]["blocks"][0]["operations"].append(
            {"id":"projection","op":"record.field","version":1,"args":[{"node":"invoke","slot":0},"different"]})
        h=cj1.digest("interface",cj1.public_view(geo,"api","survey"))
        for imp in client["imports"]: imp["interface"]=h
    mut("N39","transitive projection cannot open private nominal", "PrivateAccess",late_field,new)
    rawcase("N40","collection cardinality before materialization",b"["+b"0,"*LIMIT["maxCollectionItems"]+b"0]","ResourceLimit")
    rawcase("N41","oversized ASCII key before schema handling",b'{"'+b"a"*(LIMIT["maxStringBytes"]+1)+b'":0}',"ResourceLimit")
    return general


CRITERIA=[
    ("Официальный baseline W0",["baseline"]),
    ("Компоненты Frontend",["P01","P03","P07","P08","N01","N04","N10"]),
    ("Строгий CJ1",["N02","N17","N21","N22","N23","N24","N37","N40","N41"]),
    ("Схемы Core0",["P06","P12","N13","N14","N31","N36","B01"]),
    ("Разрешение идентичности",["P04","P05","N01","N07","N28","N32"]),
    ("Обязательные ссылки",["P13","N06","N09","N10","N27","N29","N33","N35","N39"]),
    ("Mod/1",["P02","P03","P13","N08","N11","N12","N25","N26"]),
    ("Отказ Mod/2",["N15"]),("Исторический вход",["N16"]),
    ("Эквивалентность двух входов",["P08","P09"]),
    ("Детерминированный граф",["P06","D01"]),
    ("Закрепление снимка",["P07","N03","N04","N18","N19","N20","N38","D02"]),
    ("Положительные сценарии",["P%02d"%i for i in range(1,18)]),
    ("Отрицательные сценарии",["N%02d"%i for i in range(1,42)]),
    ("Контекстная диагностика",["N01","N14","P16","B01"]),
    ("Публичный CLI",["P11","P15","P16"]),("Передача в W2",["P11","P14","P17"]),
    ("Независимые чистые запуски",["P10","D01"])
]


def benchmark():
    with tempfile.TemporaryDirectory() as folder:
        folder=Path(folder)
        inputs=[]
        for n,pkg in enumerate([VERTICAL,cj1.data("fixtures/positive/numeric.json"),
                                cj1.data("fixtures/positive/piecewise.json"),sample()]):
            file=folder/(str(n)+".cj1")
            file.write_bytes(cj1.encode(pkg))
            inputs.append((file,pkg["revisionID"]))
        started=time.perf_counter()
        for file,rev in inputs:
            api.load(file,revision=rev)
        print(json.dumps({"packages":len(inputs),"inputBytes":sum(p.stat().st_size for p,_ in inputs),
                          "loadSeconds":round(time.perf_counter()-started,5),
                          "processPeakKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))


def main():
    if not __debug__:sys.exit("W1 acceptance requires assertions")
    parser=argparse.ArgumentParser()
    parser.add_argument("--report",type=Path)
    parser.add_argument("--measure",action="store_true")
    args=parser.parse_args()
    if args.measure:
        benchmark()
        return 0
    rows=[]
    def run(id,name,fn):
        start=time.perf_counter()
        try:
            val=fn()
            row={"id":id,"name":name,"status":"Accepted"}
            if isinstance(val,dict):row["observation"]=val
        except Exception as exc:
            val=None
            row={"id":id,"name":name,"status":"Rejected","error":str(exc)}
        row["seconds"]=round(time.perf_counter()-start,4)
        rows.append(row)
        print(id,row["status"],name,row.get("error",""),flush=True)
        return val
    count=verify_baseline();start=time.perf_counter()
    try:
        with tempfile.TemporaryDirectory() as folder: scenarios(Path(folder),run)
    except Exception as exc:
        rows.append({"id":"suite","status":"Rejected","error":repr(exc)})
    osinfo=platform.freedesktop_os_release()
    target=(osinfo["ID"]=="ubuntu" and osinfo["VERSION_ID"]=="26.04" and platform.machine()=="x86_64" and "wsl2" in platform.release().lower())
    timing=subprocess.run([sys.executable,"-B",str(Path(__file__).resolve()),"--measure"],capture_output=True,text=True,check=True)
    by_id={row["id"]:row["status"] for row in rows}
    by_id["baseline"]="Accepted"
    criteria=[]
    for title,ids in CRITERIA:
        statuses={by_id.get(i,"Unknown") for i in ids}
        verdict="Rejected" if "Rejected" in statuses else ("Unknown" if "Unknown" in statuses else "Accepted")
        criteria.append({"criterion":title,"evidence":ids,"status":verdict})
    success=target and len(by_id)==len(rows)+1 and all(x["status"]=="Accepted" for x in rows+criteria)
    result={"stage":"W1","status":"Accepted" if success else "Rejected","baseline":BASELINE,"sealedFiles":count,
            "os":osinfo["PRETTY_NAME"],"kernel":platform.release(),"cpu":platform.machine(),"python":platform.python_version(),
            "seconds":round(time.perf_counter()-start,4),"runnerPeakKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "scenarios":rows,"criteria":criteria,"measurement":json.loads(timing.stdout)}
    if args.report:args.report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(result["status"],len(rows),"scenarios",result["seconds"],"s")
    return int(not success)


if __name__=="__main__":
    sys.exit(main())
