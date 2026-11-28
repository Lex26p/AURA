"""W0 acceptance runner. Runs on target WSL2. No bootstrap, ELF or program execution."""
import argparse
import copy
import hashlib
import json
import operator
import os
import platform
import struct
import subprocess
import sys
from importlib.metadata import version

from jsonschema import Draft202012Validator
import reference036 as published
from cj1 import ROOT, OPS, data, decode, digest, encode, need, normalize, package, public_view, sha
from corpus import SCHEMA, FORMS, inspect, negative, valid_schema
from legacy034 import adapt

CRITERIA = data("manifests/conformance.json")["criteria"]


def reject(expected, f):
    try:
        f()
    except ValueError as e:
        assert str(e)==expected,(expected,str(e))
    else:
        raise AssertionError("expected "+expected)


def schemas():
    Draft202012Validator.check_schema(SCHEMA)
    v=data("fixtures/positive/vertical.json")
    m=v["modules"][0]; f=m["definitions"][0]; b=f["body"]["blocks"][0]
    witnesses={"Project":v["project"],"Module":m,"Definition":f,"Function":f["body"],
               "Contract":f["body"]["contract"],"Type":{"array":4,"element":"U32"},"Block":b,
               "Operation":b["operations"][0],"Import":v["modules"][1]["imports"][0],"Export":m["exports"][0],
               "Effect":{"kind":"Read","region":"r"},"Snapshot":v["snapshot"],"Revision":v["revision"]}
    for k,x in witnesses.items():
        assert valid_schema(k,x), k
        assert not valid_schema(k,dict(x,unknownMandatory=True)), k
        assert not valid_schema(k,None), k
    assert not valid_schema("Function",dict(f["body"],result="U32"))
    envelope=data("schemas/diagnostic.json")
    Draft202012Validator.check_schema(envelope)
    diag={"version":1,"stage":"binding","revision":v["revisionID"],"module":"app","definition":"app.sample",
          "node":"a1","field":"binding","route":["i0"],"code":"MissingImport","rule":"037 §4.4",
          "expected":"i0","actual":None}
    assert Draft202012Validator(envelope).is_valid(diag)
    assert not Draft202012Validator(envelope).is_valid(dict(diag,stage="invented"))
    assert valid_schema("Constant",{"array":[{"u8":0},{"u8":255}]})
    assert not valid_schema("Constant",{"node":"temporary","slot":0})
    return list(witnesses)


def core():
    ts=data("catalog/types.json")["types"]
    assert len(ts)==len({t["type"] for t in ts})==9
    for t in ["Unit","Bool","U8","U32",{"array":4,"element":"U8"},{"nominal":{"module":"m","def":"Point"}},
              {"ref":"write","region":"local","to":"U32"}, *[{"result":k} for k in FORMS]]:
        assert valid_schema("Type",t)
    for t in ["Never","Heap","F64","Mod/2",{"array":-1,"element":"U8"},{"ref":"mut","region":"r","to":"U8"}]:
        assert not valid_schema("Type",t)
    assert {t["type"] for t in ts}=={"Unit","Bool","U8","U32","record","enum","array","Result","Ref"}
    return {"families":len(ts),"resultForms":len(FORMS)}


def catalog():
    cat=data("catalog/operations.json")["operations"]
    assert len(cat)==len(OPS)
    samples=data("fixtures/positive/op-wire.json")
    assert len(samples)==len(cat) and {s["id"] for s in samples}==set(OPS)
    opdef=SCHEMA["$defs"]["Operation"]
    dispatch={r["if"]["properties"]["op"]["const"]:r["then"]["properties"]["args"] for r in opdef["allOf"]}
    assert set(OPS)==set(dispatch)==set(opdef["properties"]["op"]["enum"])
    for s in samples:
        op=OPS[s["id"]]
        assert op["profile"]=="Core0" and op["version"]==1 and op["boundary"]
        assert {"inputs","result","errors","pre","post","effects","memory","support"}<=op.keys()
        shape=dispatch[op["opID"]]
        assert [r["$ref"].split("/")[-1] for r in shape.get("prefixItems",[])]==op["wire"]
        assert shape["minItems"]==shape["maxItems"]==len(op["wire"])
        x=s["input"]
        assert valid_schema("Operation",x), x
        bad=dict(x,args=x["args"][:-1] if x["args"] else [1])
        assert not valid_schema("Operation",bad)
    codes=data("catalog/results.json")["diagnostics"]
    groups=[c for row in codes.values() for c in row]
    assert len(groups)==len(set(groups))
    assert all(c["diagnostic"] in groups for c in data("fixtures/negative/cases.json"))
    return {"opcodes":len(cat),"shapeChecks":2*len(cat),"diagnosticCodes":len(groups)}


LIMIT={"U8":255,"U32":2**32-1,"Unit":0}


def machine_result(form,raw):
    if form["codec"]=="eax.u8-overflow/1":
        need(len(raw)==4,"BadTag")
        v=int.from_bytes(raw,"little")
        need(v<=256,"BadTag")
        return {"ok":v} if v<256 else {"err":"Overflow"}
    need(len(raw)==8,"BadTag")
    tag, reserved, payload=struct.unpack("<B3sI",raw)
    need(reserved==bytes(3),"BadTag")
    if tag==0:
        need(payload<=LIMIT[form["payload"]],"BadTag")
        return {"ok":payload}
    inverse={v:k for k,v in form["err"].items()}
    need(tag in inverse and payload==0,"BadTag")
    return {"err":inverse[tag]}


def codecs():
    assert set(SCHEMA["$defs"]["Form"]["enum"])==set(FORMS)
    count=0
    for f in FORMS.values():
        eax=f["codec"]=="eax.u8-overflow/1"
        lim=LIMIT[f["payload"]]
        values=range(lim+1) if lim<=255 else [0,1,255,256,lim]
        for v in values:
            raw=struct.pack("<I",v) if eax else struct.pack("<II",0,v)
            assert machine_result(f,raw)=={"ok":v}
            count+=1
        assert set(f["errors"])==set(f["err"]) and len(f["errors"])==len(set(f["err"].values()))
        for code,tag in f["err"].items():
            assert tag>0
            raw=struct.pack("<I",tag) if eax else struct.pack("<II",tag,0)
            assert machine_result(f,raw)=={"err":code}
            count+=1
        bad=[struct.pack("<I",257)] if eax else [struct.pack("<II",255,0),struct.pack("<II",256,0),
                                                  struct.pack("<II",next(iter(f["err"].values())),1)]
        for raw in bad+[b""]:
            reject("BadTag",lambda:machine_result(f,raw))
    return {"forms":len(FORMS),"decoded":count}


def observe(op,args):
    a=args[0]
    if op=="u8.widen": return a
    if op=="u32.convert.exact": return {"ok":a} if a<256 else {"err":"OutOfRange"}
    t,action,*_=op.split(".")
    b=args[1]
    if action in ("eq","ne","lt","le","gt","ge"):
        return getattr(operator,action)(a,b)
    value={"add":operator.add,"sub":operator.sub,"mul":operator.mul}[action](a,b)
    if value<0: return {"err":"Underflow"}
    if value.bit_length()>int(t[1:]): return {"err":"Overflow"}
    return {"ok":value}


def numeric():
    u8=data("oracle/u8.json")
    assert [x["n"] for x in u8]==list(range(256))
    for row in u8:
        r=observe("u8.mul.checked",[2,row["n"]])
        if "err" in r: r["at"]="mul"
        else:
            r=observe("u8.sub.checked",[r["ok"],1])
            if "err" in r: r["at"]="sub"
        assert r==row["expected"], row
    for row in data("oracle/u32.json"):
        assert observe(row["op"],row["args"])==row["expected"],row
    numeric_ops=[o for o in OPS.values() if "args" in o["boundary"]]
    for op in numeric_ops:
        b=op["boundary"]
        assert observe(op["opID"],b["args"])==b["expect"]
    return {"allU8":256,"u32AndConversions":len(data("oracle/u32.json")),"numericOpcodes":len(numeric_ops),
            "boundaries":{str(i):u8[i]["expected"] for i in (0,1,127,128,255)}}


def cj1():
    g=data("oracle/cj1.json")
    hist=(ROOT/"oracle/published036.cj1").read_bytes()
    assert published.digest(hist)==g["historicalDigest"] and len(hist)==g["historicalBytes"]
    published.suite()
    assert encode(g["input"]).hex()==g["hex"]
    v=data("fixtures/positive/vertical.json")
    gold=(ROOT/"oracle/vertical.cj1").read_bytes()
    v["modules"].reverse()
    v["modules"][0]["definitions"][0]["body"]["contract"]["effects"].reverse()
    other=subprocess.check_output(["node",str(ROOT/"tests/writer.cjs")],input=json.dumps(v).encode())
    assert encode(v)==other==gold and encode(decode(gold))==gold
    order=copy.deepcopy(v)
    order["modules"][0]["definitions"][0]["body"]["blocks"][0]["operations"].reverse()
    assert encode(order)!=gold
    for sample in [data("fixtures/positive/piecewise.json"),data("fixtures/positive/numeric.json")]:
        assert subprocess.check_output(["node",str(ROOT/"tests/writer.cjs")],input=json.dumps(sample).encode())==encode(sample)
    for raw,code in [(b'-0',"IntegerRange"),(b'1e1',"IntegerRange"),(b'4294967296',"IntegerRange"),
                     (br'"\ud800"',"Surrogate"),(b'\xef\xbb\xbf{}',"BOM"),(b'['*65+b']'*65,"ResourceLimit")]:
        reject(code,lambda:decode(raw))
    assert encode("é")!=encode("e\u0301")
    assert not valid_schema("Project",dict(v["project"],entry=None))
    return {"historicalBytes":len(hist),"currentBytes":len(gold),"writers":["CPython","Node.js"]}


def pin():
    v=data("fixtures/positive/vertical.json")
    inspect(v)
    rev=v["revision"]; base=v["revisionID"]
    newer=digest("revision",dict(rev,changeID="next",parents=[base]))
    storage={base:copy.deepcopy(v["snapshot"]),newer:copy.deepcopy(v["snapshot"])}
    assert newer!=base and digest("root",storage[base])==rev["root"]
    latest=newer
    assert latest!=base and storage[base]==v["snapshot"]
    tamper=copy.deepcopy(v)
    tamper["modules"][0]["definitions"][0]["body"]["blocks"][0]["operations"][1]["args"][1]["u8"]=2
    changed=package(tamper["project"],tamper["modules"],change="newConstant",parents=[base])
    inspect(changed)
    assert changed["revision"]["root"]!=rev["root"]
    versions={base:encode(v),changed["revisionID"]:encode(changed)}
    head=changed["revisionID"]
    def k(pinned):
        math=next(m for m in decode(versions[pinned])["modules"] if m["id"]=="math")
        return math["definitions"][0]["body"]["blocks"][0]["operations"][1]["args"][1]["u8"]
    assert k(base)==1 and k(head)==2
    old_module=v["modules"][0]
    renamed=copy.deepcopy(old_module)
    renamed["definitions"][0]["name"]="renamed"
    assert renamed["definitions"][0]["id"]==old_module["definitions"][0]["id"]
    assert digest("interface",public_view(renamed,"public",v["project"]["id"]))!=digest("interface",public_view(old_module,"public",v["project"]["id"]))
    assert public_view(tamper["modules"][0],"public",v["project"]["id"])==public_view(v["modules"][0],"public",v["project"]["id"])
    reject("Integrity",lambda:inspect(tamper))
    assert len({digest(t,{"id":"x"}) for t in ("record","root","revision","interface")}|{sha(encode({"id":"x"}))})==5
    typed=copy.deepcopy(old_module)
    point={"id":"Point","name":"Point","kind":"record","visibility":"public","fields":[{"id":"x","type":"U8"}]}
    typed["definitions"].append(point)
    typed["definitions"][0]["body"]["contract"]["parameters"][0]["type"]={"nominal":{"module":"math","def":"Point"}}
    before=digest("interface",public_view(typed,"public","bootstrap"))
    point["fields"][0]["type"]="U32"
    assert before!=digest("interface",public_view(typed,"public","bootstrap"))
    return {"revision":base,"root":rev["root"]}


def legacy():
    folder=ROOT/"fixtures/legacy034"
    m=(folder/"manifest.json").read_bytes()
    b,prov=adapt(m,folder,sha(m))
    assert b==(ROOT/"oracle/vertical.cj1").read_bytes()
    inspect(decode(b))
    reject("Integrity",lambda:adapt(m,folder,"sha256:"+"0"*64))
    historical=ROOT/"fixtures/historical034"
    m=(historical/"manifest.json").read_bytes()
    for mid,h in decode(m)["modules"].items():
        r=(historical/(h+".json")).read_bytes()
        assert sha(r)=="sha256:"+h and decode(r)["id"]==mid
    reject("HistoricalOnly",lambda:adapt(m,historical,sha(m)))
    return prov


def positive():
    passed=[]
    for c in data("fixtures/positive/cases.json"):
        v=data("fixtures/positive/"+c["base"]+".json")
        inspect(v)
        m=v["modules"][0]; f=m["definitions"][0]["body"]
        tests={"piecewise":(f["contract"]["result"]=={"result":"U8.Overflow.Underflow"} and
                            [b["terminator"]["op"] for b in f["blocks"]]==["result.propagate","result.propagate","return"]),
               "module-pair":{x["id"] for x in v["modules"]}=={"math","app"},
               "import":any(x["imports"] for x in v["modules"]),"export":bool(m["exports"]),
               "function-u8":f["contract"]["result"]=={"result":"U8.Overflow"},
               "function-u32":f["contract"]["parameters"][0]["type"]=="U32",
               "checked":f["blocks"][0]["operations"][0]["op"]=="u32.mul.checked",
               "result-match":any(b["terminator"]["op"]=="matchResult" for d in m["definitions"] for b in d["body"]["blocks"]),
               "foreign-read":{"kind":"Read","region":"r"} in f["contract"]["effects"],
               "cj1":encode(decode(encode(v)))==encode(v),"pinned":digest("revision",v["revision"])==v["revisionID"]}
        assert c["expected"]=="Accepted" and c["diagnostic"] is None and tests[c["input"]]
        passed.append(c["id"])
    return passed


def negatives():
    passed={}
    for c in data("fixtures/negative/cases.json"):
        assert c["expected"]=="Rejected"
        reject(c["diagnostic"],lambda:negative(c))
        passed[c["id"]]=c["diagnostic"]
    return passed


def environment():
    target=data("platform/linux-x64.json")
    env=platform.freedesktop_os_release()
    def tool(*args):
        return subprocess.check_output(args,text=True).splitlines()[0]
    facts={"os":env["PRETTY_NAME"],"kernel":platform.release(),"arch":platform.machine(),
           "python":platform.python_version(),"as":tool("as","--version"),"ld":tool("ld","--version"),
           "node":tool("node","--version"),"jsonschema":version("jsonschema")}
    assert (env["ID"],env["VERSION_ID"],facts["arch"])==("ubuntu","26.04","x86_64")
    assert "wsl2" in facts["kernel"].lower()
    assert facts["python"]==target["tools"]["python"]
    assert all(facts[k].endswith(target["tools"][t].split()[-1]) for k,t in [("as","assembler"),("ld","linker")])
    assert sys.byteorder=="little" and struct.calcsize("P")==8
    return facts


def trace():
    b=data("manifests/baseline.json")
    for path,h in b["files"].items():
        assert sha((ROOT/path).read_bytes())==h, path
    assert len(CRITERIA)==17 and len(set(c["id"] for c in CRITERIA))==17
    assert all(c["source"] and set(c["checks"])<=set(CHECKS) for c in CRITERIA)
    stages=data("manifests/stages.json")
    assert [s["stage"] for s in stages]==["W"+str(i) for i in range(9)]
    assert all(s["positive"] and s["negative"] for s in stages)
    assert b["inputRevision"]==data("fixtures/positive/vertical.json")["revisionID"]
    denied=subprocess.run([sys.executable,"-B",str(ROOT/"tests/check.py"),"--trusted-baseline","sha256:"+"0"*64],
                          capture_output=True,text=True)
    assert denied.returncode!=0 and "InvalidEvidence" in denied.stderr and "Accepted" not in denied.stdout
    return {"sealedFiles":len(b["files"]),"criteria":len(CRITERIA),"stages":len(stages),"wrongExternalPin":"Rejected"}


CHECKS=dict(core=core,schemas=schemas,catalog=catalog,codecs=codecs,numeric=numeric,cj1=cj1,pin=pin,
            legacy=legacy,positive=positive,negative=negatives,platform=environment,trace=trace)


def main():
    if not __debug__:
        sys.exit("Python -O disables W0 checks; rerun without -O")
    parser=argparse.ArgumentParser()
    parser.add_argument("--only",choices=CHECKS)
    parser.add_argument("--trusted-baseline",help="External sha256:… received from criteria owner")
    parser.add_argument("--report",help="Write evidence JSON to this path")
    args=parser.parse_args()
    fingerprint=sha((ROOT/"manifests/baseline.json").read_bytes())
    if args.trusted_baseline and args.trusted_baseline!=fingerprint:
        sys.exit("Rejected: InvalidEvidence (baseline)")
    result={"stage":"W0","criteriaVersion":1,"inputRevision":data("fixtures/positive/vertical.json")["revisionID"],
            "baseline":fingerprint,"externalPinMatched":bool(args.trusted_baseline),"checks":{}}
    for name,check in CHECKS.items():
        if args.only and args.only!=name: continue
        try:
            details=check()
            result["checks"][name]={"status":"Accepted","details":details}
        except (FileNotFoundError,PermissionError) as e:
            result["checks"][name]={"status":"Unknown","diagnostic":type(e).__name__+": "+str(e)}
        except Exception as e:
            result["checks"][name]={"status":"Rejected","diagnostic":type(e).__name__+": "+str(e)}
        print(name,result["checks"][name]["status"],result["checks"][name].get("diagnostic",""),flush=True)
    for c in CRITERIA:
        statuses=[result["checks"].get(n,{}).get("status","Unknown") for n in c["checks"]]
        result.setdefault("criteria",{})[c["id"]]="Rejected" if "Rejected" in statuses else ("Unknown" if "Unknown" in statuses else "Accepted")
    values=set(result["criteria"].values())
    result["technicalVerdict"]="Rejected" if "Rejected" in values else ("Unknown" if "Unknown" in values else "Accepted")
    result["ownerDecision"]="Unknown"
    if args.report:
        from pathlib import Path
        Path(args.report).write_text(json.dumps(result,indent=2,ensure_ascii=False)+"\n",encoding="utf8")
    print("technical",result["technicalVerdict"],"owner decision",result["ownerDecision"])
    return int(any(r["status"]!="Accepted" for r in result["checks"].values()) or (not args.only and "Unknown" in values))


if __name__=="__main__":
    sys.exit(main())
