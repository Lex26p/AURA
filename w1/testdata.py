"""W1 test inputs and content-addressed fixture publisher. No changes to W0 data."""
import copy
import json
from pathlib import Path

from .wire import ROOT, cj1

VERTICAL=cj1.data("fixtures/positive/vertical.json")


def seal(pkg,change="w1",parents=()):
    new=cj1.package(pkg["project"],pkg["modules"],change,parents)
    new["snapshot"]["locks"]=pkg.get("snapshot",{}).get("locks",[])
    return reseal_snapshot(new)


def reseal_snapshot(pkg):
    pkg["revision"]["root"]=cj1.digest("root",pkg["snapshot"])
    pkg["revisionID"]=cj1.digest("revision",pkg["revision"])
    return pkg


def put(store,tag,obj):
    raw=cj1.encode(obj); key=cj1.digest(tag,obj)
    folder=Path(store)/"objects"; folder.mkdir(parents=True,exist_ok=True)
    (folder/(key[7:]+".cj1")).write_bytes(raw)
    return key


def publish(store,pkg,generation=1,reverse=False):
    mods=list(pkg["modules"])
    if reverse: mods.reverse()
    for m in mods: put(store,"record",{"kind":"module","owner":pkg["project"]["id"],"value":m})
    put(store,"record",{"kind":"project","value":pkg["project"]})
    root=put(store,"root",pkg["snapshot"]); rev=put(store,"revision",pkg["revision"])
    assert rev==pkg["revisionID"]
    head={"format":"AURA.Store/1","root":root,"revision":rev,"generation":generation}
    tmp=Path(store)/"HEAD.next"
    tmp.write_bytes(cj1.wire(head)); tmp.replace(Path(store)/"HEAD")
    return head


def sample():
    def node(id,op,*args): return {"id":id,"op":op,"version":1,"args":list(args)}
    def ref(id): return {"node":id,"slot":0}
    def param(id,t):return {"id":id,"type":t}
    def fn(id,params,out,ops,term):
        return {"id":id,"name":"display-"+id,"visibility":"public","kind":"function",
                "body":{"contract":{"regions":[],"parameters":params,"effects":[],"result":out,"requires":[],"ensures":[]},
                        "entry":"start","blocks":[{"id":"start","parameters":[],"operations":ops,"terminator":term}]}}
    def exp(id):return {"id":"s."+id,"view":"api","target":id}
    def mod(id,defs):return {"id":id,"definitions":defs,"exports":[exp(d["id"]) for d in defs],"imports":[]}
    def bind(m,id,pid):
        return {"id":"b."+id,"provider":m["id"],"view":"api","slot":"s."+id,"expected":{"module":m["id"],"def":id},
                "interface":cj1.digest("interface",cj1.public_view(m,"api",pid))}
    addr={"module":"geometry","def":"pair"}; t={"nominal":addr}
    record={"id":"pair","kind":"record","name":"Pair","visibility":"public","fields":[param("amount","U32")]}
    other={"id":"unrelated","kind":"record","name":"Pair","visibility":"private","fields":[param("different","U8")]}
    color={"id":"color","kind":"enum","name":"Color","visibility":"public","variants":["blue","red"]}
    enum_const={"id":"tone","kind":"static","visibility":"public","name":"tone","type":{"nominal":{"module":"geometry","def":"color"}},
                "initial":{"enum":{"module":"geometry","def":"color"},"variant":"blue"}}
    read=fn("value",[param("point",t)],"U32",[node("field","record.field",{"param":"point"},"amount"),
              node("read","ref.load",ref("field"))],node("end","return",ref("read")))
    geo=mod("geometry",[record,color,enum_const,read]); geo["definitions"].append(other)
    main=fn("run",[],"U32",[node("pairNode","record.make",t,[{"field":"amount","value":{"u32":9}}]),
            node("invoke","call",{"binding":"b.value"},[],[ref("pairNode")])],node("stop","return",ref("invoke")))
    client=mod("consumer",[main]); client["imports"]=[bind(geo,"pair","survey"),bind(geo,"value","survey")]
    cfg=mod("settings",[]); cfg["parent"]="geometry"
    project=dict(VERTICAL["project"],id="survey",entry={"module":"consumer","def":"run"},ports=[])
    return cj1.package(project,[geo,cfg,client])


def external():
    pkg=sample()
    geo,_,client=pkg["modules"]
    lib=cj1.package(dict(pkg["project"],id="library",entry={"module":"geometry","def":"value"}),[geo])
    iface=cj1.digest("interface",cj1.public_view(geo,"api","library"))
    root=cj1.package(pkg["project"],[client])
    for i in client["imports"]:
        i.update(dependency="dep."+i["id"],interface=iface)
    root["snapshot"]["locks"]=[{"dependency":i["dependency"],"project":"library","module":"geometry",
        "revision":lib["revisionID"],"slot":i["slot"],"view":"api","interface":iface} for i in client["imports"]]
    return lib,seal(root)
