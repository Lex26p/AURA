"""Publish canonical Core0 functions and assemble independently checked W5 modules."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from copy import deepcopy
from graphlib import TopologicalSorter
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from w2.tests import programs as c
from w4.isa import function_symbol
from w5.support import Fault, attest, toolchain
from native.semantic import common

PID="nativeSemantic"
HERE=Path(__file__).resolve().parent
def sha(raw):
    return "sha256:"+hashlib.sha256(raw).hexdigest()


def generate(out, partial):
    common._literals.clear()
    frozen=HERE/"literals.json"
    seed = frozen if frozen.exists() else out/"literals.json"
    if seed.exists():
        for text in json.loads(seed.read_bytes()):
            common.key(text)
    groups={}
    sections=("dom_source","sir_source","sir_validation","inventory_source","types_source","memory_source")
    for section in sections:
        if partial and not (HERE/(section+".py")).exists():
            continue
        mod=importlib.import_module("native.semantic."+section)
        groups[section] = mod.definitions()
    flat=[f for rows in groups.values() for f in rows]
    funcs={f["id"]:f for f in flat}
    if len(funcs)!=len(flat):
        raise ValueError("duplicate Core0 function")
    start=c.linear("run",[],"U8",[],c.ret({"u8":0}))
    raw=c.cj1.encode(c.one(PID,[start,*flat]))
    (out/"semantic.cj1").write_bytes(raw)
    (out/"literals.json").write_bytes(c.cj1.wire(list(common._literals)))
    return groups,funcs,raw


def partition(groups):
    for family,items in groups.items():
        unit=[]; blocks=0
        for row in items:
            n=len(row["body"]["blocks"])
            if unit and blocks+n>160:
                yield family,unit
                unit=[]; blocks=0
            unit.append(row); blocks+=n
        if unit:
            yield family,unit


def make_module(unit,funcs,pid=PID):
    real=deepcopy(unit)
    local={row["id"] for row in real}
    imports=set()
    for row in real:
        for block in row["body"]["blocks"]:
            for op in [*block["operations"],block["terminator"]]:
                if op["op"]=="call":
                    to=op["args"][0]["local"]
                    if to not in local:
                        op["args"][0]={"binding":"b."+to}
                        imports.add(to)
    modules=[]; routes=[]
    if imports:
        # RC1 requires bodies when checking Mod/1 import contracts. Their objects
        # are discarded. Only the matching, independently built real modules are linked.
        declarations=[]
        for name in sorted(imports):
            source=funcs[name]
            contract=source["body"]["contract"]
            if contract["result"]!="U32":
                raise ValueError(("unsupported component link ABI",name))
            projection={**source,"body":{"contract":contract,"entry":"entry",
                                        "blocks":[c.block("entry",[],c.ret({"u32":0}))]}}
            declarations.append(projection)
        boundary=c.mod("links",declarations,sorted(imports))
        interface=c.cj1.digest("interface",c.cj1.public_view(boundary,"api",pid))
        routes=[{"id":"b."+n,"provider":"links","view":"api","slot":"s."+n,
                 "expected":{"module":"links","def":n},"interface":interface} for n in sorted(imports)]
        modules.append(boundary)
    entry="build."+real[0]["id"]
    real.append(c.linear(entry,[],"U8",[],c.ret({"u8":0})))
    modules.append(c.mod("impl",real,imports=routes))
    return c.cj1.encode(c.package(pid,modules,entry=entry,owner="impl")),sorted(imports)


def one(task):
    from w5.driver import build
    raw, key, cache, exports, imports, pid = task
    dest=cache/key
    dest.mkdir(parents=True,exist_ok=True)
    obj=dest/"impl.o"; seal=dest/"receipt.json"
    if seal.exists() and obj.exists():
        saved=json.loads(seal.read_bytes())
        if saved["source"]==sha(raw) and saved["object"]==sha(obj.read_bytes()):
            return saved
    try:
        with tempfile.TemporaryDirectory(prefix="aura-semantic-w5-") as work:
            tmp=Path(work)
            src=tmp/"unit.cj1"; src.write_bytes(raw)
            analysis_budget="RC1-default"
            try:
                m=build(src,tmp/"hosted",keep_intermediates=True)
            except Fault as rejected:
                if rejected.code!="ResourceLimit" or not isinstance(rejected.detail,dict):
                    raise
                rule=rejected.detail.get("rule","")
                from functools import partial
                from w5 import driver
                from native.frontend.config import binding
                if not any(key in rule for key in ("budget","work limit","bounded Core0 memory fixed point")):
                    raise
                # These are the public budget parameters of the Bootstrap stage APIs.
                # This second attempt is confined to compiling the component itself.
                limit=1_000_000
                analysis_budget={"defaultRefusal":rule,"componentBuildBudget":limit}
                with (binding(driver,"compile_result",partial(driver.compile_result,budget=limit)),
                      binding(driver,"build_oir",partial(driver.build_oir,budget=limit)),
                      binding(driver,"build_mir",partial(driver.build_mir,budget=limit))):
                    m=build(src,tmp/"hosted",keep_intermediates=True)
            units=[name for name,owner in m["units"].items() if owner==[pid,"impl"]]
            if len(units)!=1:
                raise ValueError("expected one implementation module")
            filename=units[0]+".o"
            data=(tmp/"hosted.build"/filename).read_bytes()
            if sha(data)!=m["objects"][filename]:
                raise ValueError("implementation object identity")
            result={"cache":key,"source":sha(raw),"object":sha(data),"buildID":m["buildID"],
                    "exports":exports,"imports":imports,"analysisBudget":analysis_budget}
            obj.write_bytes(data); seal.write_bytes(c.cj1.wire(result))
            print("Built",exports[0],len(exports),flush=True)
            return result
    except Exception as error:
        # Return the W5 diagnostic over the worker boundary, including the source function.
        return {"failure":getattr(error,"detail",str(error)),"functions":exports}


def link(out,partial=False,jobs=3,only=None,*,generator=generate,pid=PID,image_name="semantic",
         receipt_format="AURA.NativeSemantic/1",partitioner=partition):
    out.mkdir(parents=True,exist_ok=True)
    groups,funcs,raw=generator(out,partial)
    deps={name:{op["args"][0]["local"] for block in row["body"]["blocks"]
                for op in block["operations"] if op["op"]=="call"} for name,row in funcs.items()}
    if set().union(*deps.values())-set(funcs):
        raise ValueError("unresolved call in the complete semantic component")
    tuple(TopologicalSorter(deps).static_order())
    compiler=sha(c.cj1.wire([attest(),toolchain(),"AURA.W5.SemanticModules/1"]))
    cache=out/"objects"
    work=[]
    for family,rows in partitioner(groups):
        if only and family not in only:
            continue
        source,imports=make_module(rows,funcs,pid)
        key=sha(source+compiler.encode())[7:]
        work.append((source,key,cache,[r["id"] for r in rows],imports,pid))
    results=[]
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures=[pool.submit(one,item) for item in work]
        for future in as_completed(futures):
            result=future.result()
            if "failure" in result: print("FAILED",result,flush=True)
            results.append(result)
    if any("failure" in r for r in results):
        raise ValueError("some W5 modules failed")
    if only: return
    results.sort(key=lambda r:r["exports"][0])
    exported=[name for r in results for name in r["exports"]]
    imported=sorted({name for r in results for name in r["imports"]})
    if len(set(exported))!=len(exported) or set(exported)!=set(funcs) or set(imported)-set(exported):
        raise ValueError("incomplete or ambiguous component linkage")
    symbols={name:function_symbol([pid,"impl",name]) for name in exported}
    target=out/(image_name+".so")
    aliases=["--defsym="+function_symbol([pid,"links",n])+"="+symbols[n] for n in imported]
    subprocess.run(["ld","-shared","-Bsymbolic","-z","defs","-z","noexecstack","--build-id=none",
                    "-o",target,*aliases,*(cache/r["cache"]/"impl.o" for r in results)],check=True)
    addresses={p[2]:p[0] for line in subprocess.check_output(["nm","-D","--defined-only",target],text=True).splitlines()
               if len(p:=line.split())==3}
    if any(addresses[function_symbol([pid,"links",n])]!=addresses[symbols[n]] for n in imported):
        raise ValueError("ELF alias does not bind real implementation")
    from native.semantic.link_check import check_stack
    stack=check_stack(target,symbols,deps)
    receipt={"format":receipt_format,"source":sha(raw),"tables":sha((out/"literals.json").read_bytes()),
             "image":sha(target.read_bytes()),"compiler":compiler,"units":results,"symbols":symbols,
             "partial":partial,"platform":"linux-x64/1","stack":stack}
    (out/"component.json").write_bytes(c.cj1.wire(receipt))
    print("Linked",len(results),len(symbols),receipt["image"],flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--partial",action="store_true")
    p.add_argument("--only",nargs="+")
    p.add_argument("--jobs",type=int,default=3)
    args=p.parse_args()
    link(args.output.resolve(),args.partial,args.jobs,args.only)
