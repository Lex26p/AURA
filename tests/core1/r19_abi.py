"""Run a natural-layout Tagged aggregate both ways through the real R14 SysV bridge."""
from pathlib import Path
import struct
import subprocess

from allocation_package import canonical,write_archive
from r14_abi import EXAMPLES,PROJECT,prepare
from r16_suite import EVIDENCE,ROOT,cli,load,run_words,sha


def run():
    out=ROOT/"build/core1/r19/q5"
    out.mkdir(parents=True,exist_ok=True)
    base=prepare(out/"r14")
    tagged=EXAMPLES/"tagged-bridge-module.cj1"
    foreign=EXAMPLES/"tagged-provider.c"
    module=load(tagged)
    source=load(PROJECT)
    source["modules"].append(module)
    source["project"]["entry"]="tagged.taggedMain"
    src=out/"bridge.cj1"
    src.write_bytes(canonical(source))
    flags=["-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding","-fno-pie",
           "-fno-asynchronous-unwind-tables","-fno-stack-protector","-fno-ident"]
    subprocess.run(["cc",*flags,"-c",foreign,"-o",out/"tagged.o"],check=True)
    obj=out/"provider.o"
    subprocess.run(["ld","-r",base.parent/"provider.o",out/"tagged.o","-o",obj],check=True)
    provider=load(base)
    contract=provider["contract"]
    contract["imports"].update({b["symbol"]:b["signature"] for b in module["foreign"]["bindings"] if b.get("import")})
    contract["signatures"].update({s["id"]:s for s in module["foreign"]["signatures"]})
    contract["layouts"]["Tagged"]={"size":16,"align":8,"fields":[["tag","U8"],["value","U64"]],
                                  "offsets":[0,8],"representation":"C"}
    provider["objectHash"]=sha(obj)
    provider_src=out/"provider.json"
    provider_src.write_bytes(canonical(provider))
    target=out/"program"
    result=cli("build",src,"--ffi-provider",provider_src,"--output",target)
    checked=cli("verify",target,"--source",src,"--ffi-provider",provider_src,"--build-id",result["buildID"])
    observed=[]
    for index,(tag,value) in enumerate(((5,7),(7,4294967300))):
        expected=[tag+5,4*(value+3)+7,1]
        actual=run_words(target,[index],3)
        assert actual["replies"]==[expected]
        observed.append({"index":index,"offset":index*16,"expected":expected,"actual":actual})
    denied=subprocess.run([target],input=struct.pack("<Q",2),capture_output=True,timeout=45)
    assert denied.returncode==70 and not denied.stdout and not denied.stderr
    ir=Path(str(target)+".build")
    plan=load(ir/"semantic-plan.json")
    layout=plan["types"]["Tagged"]
    assert (layout["size"],layout["align"],layout["offsets"])==(16,8,[0,8])
    image=sha(target)
    assert image==checked["artifactHash"]
    files={"q5/program":target.read_bytes(),"q5/program.manifest.json":Path(str(target)+".manifest.json").read_bytes(),
           "q5/source.cj1":src.read_bytes(),"q5/provider.json":provider_src.read_bytes(),"q5/provider.o":obj.read_bytes()}
    for path in ir.iterdir():
        files["q5/program.build/"+path.name]=path.read_bytes()
    bundle=EVIDENCE/"r19-abi.zip"
    write_archive(bundle,files)
    receipt={"status":"Accepted","Q5":{"source":"q5/source.cj1","sourceHash":sha(src),"base":sha(PROJECT),
             "module":sha(tagged),"profile":source["project"]["requires"],"buildID":result["buildID"],"elf":image,
             "verified":checked["root"],"actual":observed,"bounds":{"index":2,"exit":denied.returncode},
             "calleeSaved":["rbx","rbp","r12","r13","r14","r15"],"layout":contract["layouts"]["Tagged"],
             "foreignObject":sha(obj),"provider":sha(provider_src),"c":sha(foreign),
             "savedRegisterOracle":sha(EXAMPLES/"bridge-probe.S")},"archive":sha(bundle),"test":sha(Path(__file__))}
    (EVIDENCE/"r19-abi.json").write_bytes(canonical(receipt)+b"\n")
    print("Accepted tagged C round trips at offsets 0 and 16, preserved registers and boundary at offset 32")


if __name__=="__main__":
    run()
