"""Build the backend's canonical Core0 functions using the registered W5 toolchain."""
import argparse
import importlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]))
from native.semantic import build as sharded, common, dom_source
from native.backend import abi
from w2.tests import programs as c

PID="nativeBackend"
SECTIONS=("asm_source","alloc_source","oir_source","mir_source")


def generate(out,partial,families=SECTIONS):
    common._literals.clear()
    seed=HERE/"literals.json"
    if not seed.exists():
        seed=out/"literals.json"
    if seed.exists():
        for s in json.loads(seed.read_bytes()):
            common.key(s)
    groups={"dom":[*dom_source.primitives(),*dom_source.strings(),*dom_source.equality(abi.WIDE)]}
    for name in families:
        if partial and not (HERE/(name+".py")).exists():
            continue
        groups[name]=importlib.import_module("native.backend."+name).definitions()
    rows=[f for group in groups.values() for f in group]
    funcs={r["id"]:r for r in rows}
    if len(funcs)!=len(rows):
        raise ValueError("duplicate backend definition")
    entry=c.linear("run",[],"U8",[],c.ret({"u8":0}))
    raw=c.cj1.encode(c.one(PID,[entry,*rows]))
    (out/"backend.cj1").write_bytes(raw)
    (out/"literals.json").write_bytes(c.cj1.wire(list(common._literals)))
    return groups,funcs,raw


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--jobs",type=int,default=4)
    p.add_argument("--partial",action="store_true")
    p.add_argument("--families",nargs="+",choices=SECTIONS)
    p.add_argument("--only",nargs="+")
    args=p.parse_args()
    from functools import partial
    if args.families and not args.partial:
        p.error("--families requires --partial")
    sharded.link(args.output.resolve(),args.partial,args.jobs,args.only,
                 generator=partial(generate,families=args.families or SECTIONS),pid=PID,
                 image_name="backend",receipt_format="AURA.NativeBackend/1")
