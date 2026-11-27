"""Single-snapshot AURA compiler driver for the Linux Core0 hosted profile."""
from pathlib import Path
import tempfile
from time import perf_counter

from w1.wire import Failure
from w2.semantic import compile_result
from w3.api import build as build_oir
from w3.wire import Problem
from w4.api import build as build_mir
from w4.codegen import emit as assembly, validate_artifact
from . import elf
from .inputs import open_project
from .support import AS_ARGS, LD_ARGS, HERE, Fault, attest, bounded, check, sha, tool, toolchain, wire
from .units import units


def accepted(result,stage):
    if result["status"]!="Accepted":
        d=result["diagnostic"]
        raise Fault(d["code"],d,stage=stage,status=result["status"])


def stages(front):
    sir=compile_result(front)
    oir=build_oir(sir)
    mir=build_mir(oir)
    for layer in (sir,oir,mir):
        check((front.revision,front.root)==(layer.revision,layer.root),"SnapshotMismatch","stage identity")
    check(sir.sir_hash==oir.sir_hash and oir.oir_hash==mir.oir_hash,"SnapshotMismatch","stage handoff")
    return sir,oir,mir


def timed(stats,name,work):
    start=perf_counter()
    result=work()
    stats[name]=stats.get(name,0.0)+(perf_counter()-start)*1000
    return result


def implementation():
    # These files affect either machine production or the mandatory release verdict.
    names=("driver.py","inputs.py","units.py","elf.py","support.py","publish.py","verification.py","aura.py","start.s.in","core0.ld")
    return {name:sha(bounded(HERE/name)) for name in names}


def compile_into(project, work, revision, store, reverse, stats):
    seals=attest()
    tools=toolchain()
    from shutil import which
    for row in tools.values():
        if "command" in row:
            actual=which(row["command"])
            check(actual and sha(bounded(actual))==row["sha256"],"ToolIdentity",row["command"])
    front=open_project(project,work,revision,store)
    sir,oir,mir=timed(stats,"w2w3w4Ms",lambda:stages(front))
    model=mir.model()
    packages=front.model()["packages"]
    primary=next(p["project"] for p in packages if p["revisionID"]==front.revision)
    entry=primary["entry"]
    key=[front.project,entry["module"],entry["def"]]
    fn=next((f for f in model["functions"] if f["id"]==key),None)
    check(fn and fn["signature"]["parameters"]==[] and fn["signature"]["result"]=="U8",
          "HostedEntrySignature",{"entry":key,"requires":"() -> U8","actual":fn["signature"] if fn else None},"bootstrap")
    # A private stack loan may name a region to instantiate a callee. Only an
    # observed access to a caller-provided region would need an external grant.
    formals=fn["signature"]["regions"]
    check(not any(e["kind"] in ("Read","Write") and e.get("region") in formals for e in fn["effects"]["total"]),
          "HostedEntryRegion","hosted entry needs an external region", "bootstrap")
    sources=wire(packages)
    asm=assembly(mir)
    inputs={"format":"AURA.BuildInputs/1","compiler":"AURA.W5/1","frontend":"AURA.W1/1",
            "project":front.project,"revision":front.revision,"root":front.root,"sourceHash":sha(sources),
            "sirHash":sir.sir_hash,"oirHash":oir.oir_hash,"mirHash":mir.mir_hash,"assemblyHash":sha(asm.encode()),
            "targetProfile":model["targetProfile"],"abi":model["abi"],"isa":model["isa"],"backend":model["backend"],
            "schemaVersions":model["schemaVersions"],"machineOpCatalog":1,"runtime":"linux-core0.start/1",
            "linkerScriptHash":sha(bounded(HERE/"core0.ld")),"upstream":seals,"implementation":implementation(),
            "entrySymbol":fn["symbol"],"tools":tools,"assemblerFlags":AS_ARGS,"linkerFlags":LD_ARGS}
    groups=units(asm,model)
    unit_names=["unit%04d"%idx for idx in range(len(groups))]
    order=["start.o",*(name+".o" for name in unit_names)]
    if reverse:
        order.reverse()
    inputs["objectOrder"]=order
    build_id=sha(b"aura:build:1\0"+wire(inputs))
    start=bounded(HERE/"start.s.in").decode().replace("@BUILD@",build_id[7:]).replace("@ENTRY@",fn["symbol"])
    files={"module.sir":sir.export_result(),"module.oir":oir.export_result(),"module.mir":mir.export_result(),
           "module.s":asm.encode(),"sources.json":sources,"core0.ld":bounded(HERE/"core0.ld"),"start.s":start.encode()}
    for name,(_,text) in zip(unit_names,groups,strict=True):
        files[name+".s"]=text.encode()
    for name,data in files.items():
        (work/name).write_bytes(data)
    def assemble(name):
        tool(["as",*AS_ARGS,"-o",name+".o",name+".s"],work)
        return bounded(work/(name+".o"))
    whole=timed(stats,"assemblerMs",lambda:assemble("module"))
    w4=timed(stats,"validationMs",lambda:validate_artifact(whole,mir))
    accepted(w4,"W4-object")
    objects={}
    for name in ["start",*unit_names]:
        raw=timed(stats,"assemblerMs",lambda:assemble(name))
        objects[name+".o"]=raw
        elf.inspect_object(raw)
    split=timed(stats,"validationMs",lambda:elf.verify_partition(whole,{n:objects[n] for n in order if n!="start.o"}))
    timed(stats,"linkerMs",lambda:tool(["ld",*LD_ARGS,*order],work))
    image=bounded(work/"image")
    objects={n:objects[n] for n in order}
    proof=timed(stats,"validationMs",lambda:elf.verify_link(image,objects,fn["symbol"]))
    info=elf.inspect_image(image)
    for static in model["statics"]:
        address=info["symbols"][static["symbol"]]["address"]
        check(address % static["alignment"]==0,"StaticAlignment",static["symbol"])
    label=info["symbols"].get("aura_build_"+build_id[7:])
    check(label and label["address"]==info["entry"],"ProvenanceMismatch","linked build identity")
    (work/"disassembly.txt").write_bytes(tool(["objdump","-drw","-M","intel","image"],work))
    (work/"readelf.txt").write_bytes(tool(["readelf","-W","-h","-l","-S","-s","-r","image"],work))
    (work/"elf-validation.json").write_bytes(wire({"image":info,"partition":split,"linked":proof,"w4":w4}))
    emitted=[*files,"module.o",*order,"link.map","readelf.txt","disassembly.txt","elf-validation.json"]
    manifest={**inputs,"format":"AURA.BuildManifest/1","buildID":build_id,"artifactHash":sha(image),
              "objects":{n:sha(raw) for n,raw in objects.items()},"units":dict(zip(unit_names,[g[0] for g in groups],strict=True)),
              "link":proof,"symbols":info["symbols"],"w4ObjectTextHash":w4["textHash"],
              "intermediates":{name:sha(bounded(work/name)) for name in emitted},
              "validation":{s:"Accepted" for s in ("frontend","sir","oir","mir","assembly","etRel","linkedELF","provenance")}}
    stats.update(elfBytes=len(image),objectBytes=sum(map(len,objects.values())))
    return manifest


def build(project, output, *, keep_intermediates=False, reproducible=True, reverse_objects=False,
          revision=None, store=None, emit=(), target="linux-x64", profile="core0", metrics=None):
    from .publish import publish
    stats=metrics if metrics is not None else {}
    start=perf_counter()
    try:
        check(target=="linux-x64" and profile=="core0","UnsupportedProfile",[target,profile])
        with tempfile.TemporaryDirectory(prefix="aura-w5-") as name:
            work=Path(name)
            manifest=compile_into(project,work,revision,store,reverse_objects,stats)
            publish(Path(output),work,manifest,keep_intermediates,emit)
        return manifest
    except (Failure,Problem) as exc:
        d=exc.report()
        code=d["diagnostic"]["code"]
        raise Fault(code,d["diagnostic"],stage="W1-W4",status="Unknown" if code=="ResourceLimit" else d["status"]) from exc
    except elf.ElfFault as exc:
        raise Fault(exc.code,exc.detail,stage="ELF",status="Unknown" if exc.code in ("ResourceLimit","ELFLinkEvidence") else "Rejected") from exc
    except (OSError,MemoryError,RecursionError) as exc:
        raise Fault("ResourceLimit" if not isinstance(exc,OSError) else "BuildIO",str(exc),status="Unknown") from exc
    finally:
        stats["driverMs"]=(perf_counter()-start)*1000
