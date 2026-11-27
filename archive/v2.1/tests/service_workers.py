"""Exercise resource sharing by dynamic siblings and ordering across a future effect."""
from pathlib import Path
import sys
import tempfile

from stand import ROOT, Project, require, save, sha


def model():
    types={"Empty":{}, "Document":{"code":"Text","content":"Text","size":"Int"},
           "Item":{"key":"Text","value":"Text"}, "Key":{"key":"Text"},
           "Added":{"code":"Text","key":"Text"}, "Found":{"code":"Text","key":"Text","value":"Text"},
           "Two":{"left":"List:Empty","right":"List:Empty"}, "Pending":{"record":"List:Item"}}
    caps={}
    events={}
    routes={}
    source=["var","input"]
    unchanged=["var","state"]
    empty=["lit","Empty",{}]
    for alias,adapter,operation,request,reply,handler in (
            ("doc","file-v1","read","Empty","Document","onRead"),
            ("write","record-db-v1","add","Item","Added","onAdded"),
            ("lookup","record-db-v1","get","Key","Found","onLookup")):
        notice=alias+"Notice"
        types[notice]={"operation":"Text","status":"Text","result":reply,"request":request}
        caps[alias]={"adapter":adapter,"operation":operation,"request":request,"result":reply,
                     "resultEvent":handler,"limits":{"maxBytes":4096}}
        next_state=unchanged if alias!="lookup" else ["get",["get",source,"result"],"value"]
        events[handler]={"input":notice,"result":"Empty","next":next_state,"out":empty}
        routes[alias]={"call":alias,"emit":{}}
    for route,typ,reducer,output,emits,payload in (
            ("fan","Empty","split","Two",{"left":"doc","right":"doc"},
             {field:["list","Empty",empty] for field in ("left","right")}),
            ("provision","Item","scheduleWrite","Pending",{"record":"write"},
             {"record":["list","Item",source]})):
        worker="copy"+typ
        events[worker]={"input":typ,"result":typ,"next":unchanged,"out":source}
        events[reducer]={"input":typ,"result":output,"next":unchanged,"out":["record",output,payload]}
        routes[route]={"compute":worker,"publish":reducer,"emit":emits}
    return {"format":"AURA21","types":types,"stateType":"Text","initial":"-","functions":{},
            "events":events,"capabilities":caps,
            "service":{"workers":4,"pending":12,"maxEvents":3,"maxTasks":3,
                       "adapterLimits":{"record-db-v1":2,"file-v1":2},"sharedReads":["doc","lookup"],
                       "ingress":{"fan":"Empty","provision":"Item","lookup":"Key"},"routes":routes},
            "contract":{"properties":[],"cases":[{"name":"fanout","steps":[{"event":"split","input":{},
                         "expect":{"left":[{}],"right":[{}]}}]}]}}


def scenario(exe,slowfile,db,base,ceiling):
    p=Project(exe,base)
    p.run("new")
    p.run("register",ROOT/"demo/file-manifest.json",
          save(base/"file-install.json",{"executable":str(slowfile),"sha256":sha(slowfile),
                                         "timeoutMs":5500,"maxProcesses":ceiling}))
    p.register(db,ROOT/"demo/db-manifest.json",timeout=5000)
    p.run("init",save(base/"model.json",model()))
    p.run("deploy","worker-test")
    doc=base/"data.txt"
    doc.write_bytes(b"independent reads")
    records=base/"records.db"
    records.touch()
    p.grant("doc",doc)
    p.grant("write",records,write=True)
    p.grant("lookup",records)
    p.run("s-start","worker","R1")
    def submit(serial,route,value):
        body=save(base/"input.json",value)
        require(p.data("s-submit","worker","user",str(serial),route,body)["status"]=="accepted","ingress refused")
    submit(1,"fan",{})
    if ceiling==2:
        submit(2,"provision",{"key":"stock","value":"ready"})
        submit(3,"lookup",{"key":"stock"})
    p.run("s-drain","worker")
    trace=p.data("s-trace","worker")
    readers=[r for r in trace["runs"] if r["route"]=="doc"]
    require(len(readers)==2,"expected exactly two external siblings")
    concurrent=max(r["beginNs"] for r in readers)<min(r["endNs"] for r in readers)
    require(concurrent==(ceiling==2),"per-installation shared read limit not respected")
    if ceiling==2:
        writes=[r for r in trace["runs"] if r["route"]=="write"]
        lookups=[r for r in trace["runs"] if r["route"]=="lookup"]
        require(len(writes)==len(lookups)==1 and writes[0]["endNs"]<=lookups[0]["beginNs"],
                "younger lookup passed an older dynamically emitted write")
        view=p.data("s-status","worker")
        require(view["state"]=="ready","lookup did not see the older root's database value")
    require("match" in p.run("s-replay","worker"),"offline replay differs")
    print(f"PASS dynamic sibling shared-read limit={ceiling}, physical-overlap={concurrent}")
    if ceiling==2:
        print("PASS younger root observed a write emitted by an earlier input")


if __name__=="__main__":
    exe=Path(sys.argv[1]).resolve(strict=True)
    suffix=exe.suffix
    file=Path(sys.argv[2]).resolve(strict=True) if len(sys.argv)>2 else exe.parent/"fixtures"/("aura-file-slow"+suffix)
    db=Path(sys.argv[3]).resolve(strict=True) if len(sys.argv)>3 else exe.parent/"adapters"/("aura-record-db"+suffix)
    with tempfile.TemporaryDirectory(prefix="aura21-workers-") as tmp:
        for ceiling in (2,1):
            scenario(exe,file,db,Path(tmp)/str(ceiling),ceiling)
