"""Attribute the rebuilt Q8 application object to actual functions and relocations."""
import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from allocation_package import canonical, digest
from r16_suite import ROOT, load, sha


def functions(folder):
    work=folder/"program.build"
    ir=load(work/"native-machine.json")["functions"]
    app=work/"structured.o"
    with TemporaryDirectory(prefix="aura-o6-sections-") as tmp:
        folder=Path(tmp)
        sections={}
        for section in sorted({f["section"] for f in ir.values()}):
            raw=folder/"section"
            subprocess.run(["objcopy","--dump-section",f"{section}={raw}",app,folder/"image.o"],check=True)
            sections[section]=raw.read_bytes()
        items={}
        for name,fn in ir.items():
            start=fn["spans"][0][0]
            end=fn["spans"][-1][1]
            code=sections[fn["section"]][start:end]
            assert len(code)==end-start==fn["size"] and end>start
            # Keep relocation kind, target and addend. Both offsets and target
            # link addresses can move when another function changes length.
            relocs=[[offset-start,kind,target,addend] for offset,kind,target,addend,_ in fn["relocations"]]
            assert all(0<=r[0]<len(code) for r in relocs)
            items[name]={"size":len(code),"raw":digest(code),"relocations":digest(canonical(relocs))}
    return {"object":sha(app),"fileBytes":app.stat().st_size,"functions":items}


def compare(root):
    before,after=(functions(root/kind) for kind in ("original","edited"))
    old,new=before["functions"],after["functions"]
    same=sorted(k for k in new if old.get(k)==new[k])
    assert before["object"]!=after["object"] and "combine" in new.keys()-old.keys()
    assert "main" not in same and "encode" in same
    return {"original":before,"edited":after,"unchangedFunctions":same,
            "unchangedFunctionBytes":sum(new[k]["size"] for k in same),
            "totalEditedFunctionBytes":sum(v["size"] for v in new.values()),
            "method":"ET_REL section slice and normalized relocation (relative offset, kind, symbol, addend); excludes entry, padding and metadata"}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("products",type=Path)
    args=parser.parse_args()
    row=compare(args.products)
    (ROOT/"evidence/optimization/o6-objects.json").write_bytes(canonical(row)+b"\n")
    print("Verified bytes and relocations of the edited Q8 application:",row["unchangedFunctions"])
