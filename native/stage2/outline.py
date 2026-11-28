"""Run the Core0 region planner on the actual CFG of the pinned compiler definition."""
import argparse
from pathlib import Path
import shutil
import struct
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from native.driver.toolchain import build_id, validation_id
from native.stage2.identity import compiler_release
from w5.publish import atomic, locations
from w5.support import ROOT, bounded, check, parse, sha, wire

HERE = Path(__file__).resolve().parent
WORDS = struct.Struct("<4096I")
SOURCE = HERE/"outline.cj1"


def records(x):
    if isinstance(x,dict):
        yield x
        for value in x.values():
            yield from records(value)
    elif isinstance(x,list):
        for value in x:
            yield from records(value)


def frame(definition, anchor):
    """Serialize block/edge IDs and SSA use/def relations. The ELF chooses all copy operations."""
    body = definition["body"]
    blocks = {b["id"]:b for b in body["blocks"]}
    names = sorted(blocks)
    block_id = {name:i for i,name in enumerate(names,1)}
    node_owner = {op["id"]:block_id[name] for name,b in blocks.items()
                  for op in [*b["operations"],b["terminator"]]}
    edges,uses = [],[]
    for name in names:
        b = blocks[name]
        here = block_id[name]
        for ref in records(b["terminator"]["args"]):
            if "target" in ref:
                edges.append((here,block_id[ref["target"]],len(ref["args"])))
        for op in [*b["operations"],b["terminator"]]:
            for ref in records(op["args"]):
                if "node" in ref:
                    uses.append((here,node_owner[ref["node"]]))
                if "block" in ref and "param" in ref:
                    uses.append((here,block_id[ref["block"]]))
    params = [p["id"] for p in body["contract"]["parameters"]]
    check(0<len(names)<=128 and len(edges)<=256 and len(uses)<=1024 and len(params)<=16,
          "ResourceLimit","planner input planes")
    words = [0]*4096
    words[:6] = [len(names),block_id[body["entry"]],block_id[anchor],len(edges),len(uses),len(params)]
    for i,edge in enumerate(edges):
        words[16+3*i:19+3*i] = edge
    for i,use in enumerate(uses):
        words[800+2*i:802+2*i] = use
    return WORDS.pack(*words),names,params


def checked_source(folder, doc, name):
    raw = bounded(folder/name)
    check(sha(raw)==doc["files"][name],"SnapshotMismatch",name)
    return raw


def archive(path, files):
    with ZipFile(path,"w",compression=ZIP_DEFLATED) as z:
        for name,raw in sorted(files.items()):
            info = ZipInfo(name,(1980,1,1,0,0,0))
            info.create_system,info.external_attr = 3,0o100644<<16
            z.writestr(info,raw,compress_type=ZIP_DEFLATED)


def issue(exe, snapshot, folder, evidence):
    exe,folder,snapshot,evidence = (Path(p).resolve() for p in (exe,folder,snapshot,evidence))
    folder.mkdir(parents=True,exist_ok=True)
    evidence.parent.mkdir(parents=True,exist_ok=True)
    producer = compiler_release(exe)
    doc = parse(bounded(snapshot/"snapshot.json"))
    check(doc["compiler"]==producer and producer["generation"]==1 and
          doc["snapshotID"]==sha(wire({k:v for k,v in doc.items() if k!="snapshotID"})),
          "SnapshotMismatch","planner compiler/source")
    parent = checked_source(snapshot,doc,doc["units"][76][3])
    original = parse(checked_source(snapshot,doc,"source-backend.cj1"))
    definition, = [f for f in original["modules"][0]["definitions"] if f["id"]=="bpErrorTag"]
    data,labels,params = frame(definition,"next75")

    out,report = folder/"planner",folder.with_name(folder.name+"-driver.json")
    directory,manifest = locations(out)
    if not manifest.exists():
        subprocess.run([exe,"build",SOURCE,"--clean","--output",out,"--diagnostics",report],check=True)
    m,r = parse(bounded(manifest)),parse(bounded(report))
    check(m["components"]=={"stage1":producer} and r["compiler"]==producer and r["reused"]==[] and
          r["status"]=="Accepted" and r["adapterAudit"]["pythonProducerCalls"]==r["adapterAudit"]["nativeLibraryLoads"]==0 and
          r["buildID"]==m["buildID"]==build_id(m) and r["validationID"]==m["validationID"]==validation_id(m) and
          sha(bounded(out))==m["artifactHash"] and parse(bounded(directory/"sources.json"))==[parse(bounded(SOURCE))],
          "ProvenanceMismatch","native W5 region planner")
    unit, = [name+".o" for name,owner in m["units"].items() if owner==["auraPhysicalPlanner","app"]]
    obj = bounded(directory/unit)
    check(sha(obj)==m["objects"][unit],"ProvenanceMismatch","region planner implementation")
    runner,host = folder/"region-planner",HERE/"outline_host.c"
    cc = Path(shutil.which("cc")).resolve()
    flags = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,--build-id=none"]
    subprocess.run([cc,*flags,host,directory/unit,"-o",runner],check=True)
    result = subprocess.run([runner],input=data,capture_output=True,timeout=20,check=True)
    words = WORDS.unpack(result.stdout)
    check(not result.stderr and words[8]==3 and words[9]==labels.index("next75")+1 and
          words[10]==len(params) and words[12]>0,"InvalidFragment","native dispatch instructions")
    actions = words[3201:3201+len(labels)]
    check(set(actions)=={1,2} and words[11]==actions.count(2),"InvalidFragment","native copy instructions")
    forwarding = words[3400:3400+len(params)]
    check(forwarding==tuple(range(1,len(params)+1)),"InvalidFragment","native parameter forwarding")
    # Alter one use/definition pair across the boundary. The same Core0 ELF must
    # reject this frame before it can emit a tail-call plan.
    bad = list(WORDS.unpack(data))
    bad[4] += 1
    check(bad[4]<=1024,"ResourceLimit","negative control frame")
    pos = 800+2*(bad[4]-1)
    bad[pos:pos+2] = [actions.index(2)+1,actions.index(1)+1]
    control = subprocess.run([runner],input=WORDS.pack(*bad),capture_output=True,timeout=20)
    check((control.returncode,control.stdout,control.stderr)==(1,b"",b""),
          "InvalidFragment","native planner admitted a cross-region SSA reference")
    package = evidence.with_name("native-tail-proof.zip")
    archive(package,{"input.le32":data,"output.le32":result.stdout,"planner.o":obj,"region-planner":bounded(runner),
                     "planner.manifest.json":bounded(manifest),"blocks.json":wire(labels)})
    row = {"format":"AURA.NativeTailPlan/1","status":"Accepted","producer":producer,"sourceSnapshotID":doc["snapshotID"],
           "definition":"bpErrorTag","helper":"bpErrorTagTail","parentSource":sha(parent),"definitionHash":sha(wire(definition)),
           "operation":"TAIL_CALL_RETURN","entry":labels[words[9]-1],"forward":[params[i-1] for i in forwarding],
           "prefix":[k for k,v in zip(labels,actions,strict=True) if v==1],
           "suffix":[k for k,v in zip(labels,actions,strict=True) if v==2],
           "entryEdges":words[12],"crossRegionControl":{"input":sha(WORDS.pack(*bad)),"exit":1,"outputBytes":0},
           "plannerSource":sha(bounded(SOURCE)),"plannerBuildID":m["buildID"],
           "plannerValidationID":m["validationID"],"plannerObject":sha(obj),"runnerSHA":sha(bounded(runner)),
           "transport":sha(bounded(host)),"platformCompiler":sha(bounded(cc)),"flags":flags,
           "inputFrameSHA":sha(data),"outputFrameSHA":sha(result.stdout),"artifactArchive":sha(bounded(package))}
    row["validationID"] = sha(wire(row))
    atomic(evidence,wire(row))
    print(row["validationID"],len(row["prefix"]),len(row["suffix"]),row["entry"],flush=True)


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--snapshot",type=Path,default=ROOT/"build/w8.10/source")
    p.add_argument("--work",type=Path,default=ROOT/"build/w8.10/outline")
    p.add_argument("--evidence",type=Path,default=ROOT/"evidence/bootstrap/w8.10/native-tail-plan.json")
    args = p.parse_args()
    issue(args.compiler,args.snapshot,args.work,args.evidence)
