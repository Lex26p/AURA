"""Build the independent native provider and qualify the public R14 SysV bridge."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha

EXAMPLES=ROOT/"examples/system-machine"
PROJECT=EXAMPLES/"bridge.cj1"
WORK=ROOT/"build/core1/r14/abi"
RECORD=ROOT/"evidence/core1/r14-abi.json"
EXPECTED=[92,17,202,40,8,1,4294967312,4294967312,4612811918334230528,41,23,14,13294967312,27,249,12345686,1,1,55]


def run(argv,**kwargs):
    return subprocess.run(argv,capture_output=True,timeout=180,**kwargs)


def prepare(directory):
    directory.mkdir(parents=True,exist_ok=True)
    c=EXAMPLES/"bridge-provider.c"
    probe=EXAMPLES/"bridge-probe.S"
    flags=["-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding","-fno-pie",
           "-fno-asynchronous-unwind-tables","-fno-stack-protector","-fno-ident"]
    for args in (["cc",*flags,"-c",c,"-o","provider-c.o"],
                 ["as","--64",probe,"-o","probe.o"],
                 ["ld","-r","provider-c.o","probe.o","-o","combined.o"],
                 ["objcopy","--localize-symbol=bridge_saved_probe","combined.o","provider.o"]):
        p=run(args,cwd=directory)
        assert p.returncode==0,(args,p.stderr)
    obj=directory/"provider.o"
    # Explicit sizes and offsets checked by independent C11 static assertions.
    mod=load(PROJECT)["modules"][0]
    sizes={"Pair":(16,8,[0,8]),"Mixed":(16,8,[0,8]),"Box":(24,8,[0,16]),"PackedWord":(9,1,[0,1]),"Padded":(16,16,[0])}
    layouts={}
    for t in mod["types"]:
        if t["id"] in sizes:
            n,a,off=sizes[t["id"]]
            layouts[t["id"]]={"size":n,"align":a,"offsets":off,"fields":t["fields"],"representation":t["layout"]}
    decls=mod["foreign"]
    contract={"imports":{x["symbol"]:x["signature"] for x in decls["bindings"] if x.get("import")},
              "signatures":{s["id"]:s for s in decls["signatures"]},"layouts":layouts}
    manifest={"format":"AURA.Core1.MachineProvider/1","object":obj.name,"objectHash":sha(obj),"contract":contract}
    path=directory/"provider.json"
    path.write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    return path


def cli(*args):
    p=run(["sh",ROOT/"aura",*args])
    assert not p.stderr,p.stderr.decode()
    return p.returncode,json.loads(p.stdout)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepare-only",action="store_true")
    args=parser.parse_args()
    provider=prepare(WORK)
    if args.prepare_only:
        print(provider)
        return
    image=WORK/"program"
    status,built=cli("build",PROJECT,"--ffi-provider",provider,"--output",image)
    assert status==0 and built["published"],built
    runs={}
    for mode,expected in ((0,0),(1,71),(2,74),(3,71),(4,70)):
        p=run([image],input=struct.pack("<Q",mode))
        words=[x for x, in struct.iter_unpack("<Q",p.stdout)]
        assert not p.stderr and p.returncode==expected,(mode,p.returncode,p.stderr,words)
        assert words==(EXPECTED if mode==0 else []),(mode,words)
        runs[mode]={"exit":p.returncode,"words":words}
    asm=run(["objdump","-dr",Path(str(image)+".build")/"machine-abi.o"],check=True).stdout.decode()
    assert "xmm" in asm and "call" in asm and "call   *" in asm and "owner_run" in asm
    linked=run(["objdump","-d","--disassemble=aura_r14_abi_invoke_Pressure",image],check=True).stdout.decode()
    assert "%xmm7" in linked and "%r9" in linked and "call   *" in linked and "movdqu" in asm
    link=load(Path(str(image)+".build")/"runtime-link.json")
    conventions=link["conventions"]
    assert conventions["Wide"]["sret"] and conventions["Wide"]["stackBytes"]>0
    assert conventions["Mix"]["classes"]==["SSE","INTEGER"]
    assert conventions["Vector"]["classes"]==["SSE","SSEUP"]
    assert conventions["Packed"]["args"][0]["classes"]==["MEMORY"]
    assert conventions["Padding"]["classes"]==["INTEGER","NO_CLASS"]
    assert conventions["Padding"]["args"][-1]["registers"]==[[0,"r9",8]]
    pressure=conventions["Pressure"]["args"]
    assert "stack" in pressure[5] and pressure[6]["registers"]==[[0,"r9",8]]
    assert pressure[-1]["stack"]%16==0 and "stack" in pressure[-2]
    mod=load(PROJECT)
    failures={}
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"bad.cj1"
        for label,expect in (("bad-abi","UnsupportedForeignABI"),("signature","FunctionSignature"),
                             ("effects","ForeignEffect"),("scope","ForeignLifetime"),
                             ("effectful-export","ForeignEffect"),("embedded-callback","ForeignType")):
            bad=deepcopy(mod)
            f=bad["modules"][0]["foreign"]
            if label=="bad-abi":
                f["signatures"][0]["abi"]="win64"
            elif label=="effects":
                bad["modules"][0]["functions"][-1]["body"].insert(0,["do",["fn.call",["fn.addr","probe"],[]]])
            elif label=="signature":
                f["bindings"][0]["signature"]="Private"
            elif label=="effectful-export":
                bad["modules"][0]["functions"][0]["body"].insert(0,["do",["fn.call",["fn.addr","probe"],["ffi"]]])
            elif label=="embedded-callback":
                f["signatures"][0]["params"]=["Table"]
            else:
                f["signatures"][0]["scope"]="heap"
            path.write_text(json.dumps(bad))
            code,res=cli("inspect",path)
            assert code and res["diagnostics"][0]["code"]==expect,(label,res)
            failures[label]=expect
        changed=load(provider)
        changed["contract"]["layouts"]["Pair"]["offsets"]=[8,0]
        wrong=WORK/"wrong-layout.json"
        wrong.write_text(json.dumps(changed))
        code,res=cli("build",PROJECT,"--ffi-provider",wrong,"--output",image)
        assert code and res["diagnostics"][0]["code"]=="IncompatibleForeignABI" and sha(image)==built["artifactHash"],res
        failures["provider-layout"]="IncompatibleForeignABI"
    result={"status":"Accepted","test":sha(Path(__file__)),"elf":sha(image),"buildID":built["buildID"],
            "project":sha(PROJECT),"foreignObject":sha(WORK/"provider.o"),"ownerManifest":sha(provider),
            "foreignSources":{n:sha(EXAMPLES/n) for n in ("bridge-probe.S","bridge-provider.c")},
            "runs":runs,"rejected":failures,"conventions":conventions,"adapterSource":link["adapterSource"],
            "adapterObject":link["objectHashes"]["machine-abi.o"]}
    RECORD.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted SysV C bridge, nested exports, typed callbacks, aligned stack and four machine refusals",sha(image))


if __name__=="__main__":
    main()
