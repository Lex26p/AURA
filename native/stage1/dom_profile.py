"""Stage 0-only arena layout for building compiler-sized units from pinned Core0.

The Stage 1 product still compiles the unmodified four canonical projects.
Only their registered *producer tools* use this bounded storage allocation.
"""
import argparse
from contextlib import ExitStack, contextmanager
from functools import partial
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from native.semantic import abi
from native.semantic import build as bootstrap
from native.semantic import type_abi
from native.frontend.config import binding
from native.stage1.project import SOURCES, pin
from w1.wire import cj1
from w5.support import sha, wire
from w7.mod_inputs import seal


HANDLES = 1_000_000
INPUT = 65_536
HBASE = 2_000_000
PBASE = HBASE + 4*HANDLES
PLIMIT = PBASE + 20_000_000


def source_planes():
    """Original ABI → fresh disjoint storage, in words. Queues keep their limits."""
    planes = {}
    end = PLIMIT
    def add(old, size):
        nonlocal end
        if old in planes:
            raise ValueError(("duplicate relocation",old))
        planes[old] = end
        end += size

    for i in [*range(21),22]:
        add(type_abi.NODE_BLOCK + type_abi.N*i,INPUT)
    add(type_abi.STACK,INPUT)
    add(type_abi.STACK_IDX,INPUT)
    for old in (1_025_576,1_093_768,1_101_960,1_110_152,1_118_344):
        add(old,INPUT)
    add(1_033_768,HANDLES)  # DECL_WIDTH memo indexes normalized / generated handles.
    for i in range(13):
        add(1_510_000 + i*abi.INPUT_LIMIT,INPUT)
    return planes,end


PLANES, WORDS = source_planes()


def remap_function(f, group):
    """Relocate typed array sizes and audited arena-address operands, not catalog values."""
    if f["id"]=="run":
        return
    params = f["body"]["contract"]["parameters"]
    old_array = params[0]["type"]["to"]
    if old_array != {"array":abi.WORDS,"element":"U32"}:
        raise ValueError(("compiler arena signature",group,f["id"],old_array))
    old_array["array"] = WORDS
    for block in f["body"]["blocks"]:
        for op in [*block["operations"],block["terminator"]]:
            for index,arg in enumerate(op["args"]):
                if not isinstance(arg,dict) or set(arg)!={"u32"}:
                    continue
                val=arg["u32"]
                if val==abi.HBASE and f["id"].startswith("j") and op["op"]=="u32.add.checked" and index==0:
                    arg["u32"]=HBASE
                elif val==abi.MAX_HANDLE and f["id"]=="jNode":
                    arg["u32"]=HANDLES
                elif val==abi.PLIMIT and f["id"] in ("jAlloc","bpStaticImage"):
                    arg["u32"]=PLIMIT
                elif group=="semantic" and val in PLANES:
                    arg["u32"]=PLANES[val]


def generate(group, out, subset):
    if subset:
        raise ValueError("complete tool images required")
    raw,p=pin(SOURCES[group])
    rows=p["modules"][0]["definitions"]
    for f in rows:
        remap_function(f,group)
    model=seal(p)
    content=cj1.encode(model)
    (out/(group+".cj1")).write_bytes(content)
    (out/"literals.json").write_bytes(SOURCES[group].with_name("literals.json").read_bytes())
    profile={"input":sha(raw),"output":sha(content),"revision":model["revisionID"],
             "words":WORDS,"handleLimit":HANDLES,"inputLimit":INPUT,"heapBase":PBASE,
             "heapLimit":PLIMIT,"handleBase":HBASE,"planes":PLANES if group=="semantic" else {}}
    (out/"layout.json").write_bytes(wire(profile))
    funcs={f["id"]:f for f in rows if f["id"]!="run"}
    return {group:list(funcs.values())},funcs,content


@contextmanager
def transport():
    """Use only around the two expanded tool sessions in one dedicated build worker."""
    with ExitStack() as bound:
        for field,size in (("WORDS",WORDS),("HBASE",HBASE),("PBASE",PBASE),
                           ("PLIMIT",PLIMIT),("MAX_HANDLE",HANDLES),("INPUT_LIMIT",INPUT)):
            bound.enter_context(binding(abi,field,size))
        yield


def build(output, group, jobs):
    folder=output/group
    folder.mkdir(parents=True,exist_ok=True)
    bootstrap.link(folder,False,jobs,generator=partial(generate,group),pid={"semantic":"nativeSemantic",
                   "backend":"nativeBackend"}[group],image_name=group,
                   receipt_format={"semantic":"AURA.NativeSemantic/1","backend":"AURA.NativeBackend/1"}[group])


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--component",required=True,choices=("semantic","backend"))
    parser.add_argument("--jobs",type=int,default=2)
    parser.add_argument("--source-only",action="store_true")
    args=parser.parse_args()
    if args.source_only:
        folder=args.output.resolve()/args.component
        folder.mkdir(parents=True,exist_ok=True)
        generate(args.component,folder,False)
        print(json.loads((folder/"layout.json").read_bytes()))
    else:
        build(args.output.resolve(),args.component,args.jobs)
