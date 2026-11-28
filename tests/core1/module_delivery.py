"""Exercise immutable, typed Core1 library releases via the public CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
EXAMPLES=ROOT/"examples/libraries"
OUT=ROOT/"build/core1/r9/a3"


def load(path):
    return json.loads(path.read_bytes())


def raw(model):
    return json.dumps(model,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()


def sha(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def expect(ok,detail):
    if not ok:
        raise AssertionError(detail)


def command(*args,denied=None):
    proc=subprocess.run(["sh",ROOT/"aura",*args],cwd=ROOT,capture_output=True,timeout=600)
    try:
        result=json.loads(proc.stdout)
    except ValueError as exc:
        raise AssertionError((proc.returncode,proc.stdout[:500],proc.stderr[:500])) from exc
    if denied is None:
        expect(proc.returncode==0 and not proc.stderr and result["status"]=="Accepted",result)
    else:
        expect(proc.returncode==1 and not proc.stderr and not result["published"] and
               result["status"]=="Rejected" and [d["code"] for d in result["diagnostics"]]==[denied],
               {"wanted":denied,"actual":result})
    print(str(args[0]),str(args[1]),denied or "Accepted",flush=True)
    return result


def observe(image,values,target,wanted):
    frame=struct.pack("<"+"I"*(len(values)+2),target,len(values),*values)
    p=subprocess.run([image],input=frame,capture_output=True,timeout=15)
    expect((p.returncode,p.stdout,p.stderr)==(0,struct.pack("<III",*wanted),b""),(image,p.returncode,p.stdout,p.stderr))
    return {"input":list(values),"target":target,"exit":p.returncode,"stdout":p.stdout.hex(),"stderr":p.stderr.hex()}


def product(path):
    m=load(Path(str(path)+".manifest.json"))
    expect(m["artifactHash"]==sha(path.read_bytes()),"ELF hash")
    return {k:m[k] for k in ("buildID","artifactHash","resolvedSourceHash","sourceHash","dataFlow","libraryModules")}


def receipt(result):
    return {k:result[k] for k in ("status","published","stage","lastAccepted","diagnostics")}


def scenario(work,compiler):
    store=work/"store"
    base_lock=work/"traits.lock"
    client_lock=work/"client.lock"
    v1_lock=work/"v1.lock"
    deps=["--lock",base_lock,"--package-store",store]
    def pack(src,out,options=(),denied=None):
        return command("package","build",src,"--compiler",compiler,"--output",out,*options,denied=denied)
    def install(src,where=store,denied=None):
        return command("package","install",src,"--store",where,denied=denied)
    def pin(name,lock,update=False,denied=None):
        return command("package","lock","--root",name,"--store",store,"--output",lock,
                       *(["--update"] if update else []),denied=denied)
    def client(output,lock,where=store,source=EXAMPLES/"client.cj1",denied=None):
        return command("build",source,"--compiler",compiler,"--lock",lock,"--package-store",where,"--output",output,denied=denied)
    support=work/"traits.aulib"
    pack(EXAMPLES/"traits.json",support)
    install(support)
    pin("coreTraits@1.0.0",base_lock)
    first=work/"inventory-v1.aulib"
    last=work/"inventory-v2.aulib"
    v1=pack(EXAMPLES/"inventory.json",first,deps)
    install(first)
    pin("inventory@1.0.0",v1_lock)
    client_lock.write_bytes(v1_lock.read_bytes())
    before=work/"client-v1"
    client(before,client_lock)
    initial=product(before)
    expect(set(initial["libraryModules"]["packages"])=={"coreTraits","inventory"},"two-package transitive closure")
    unique=observe(before,[5,0,7],0,[1,1,0])
    duplicates=observe(before,[9,0,0,7],0,[1,1,0])
    observations={"v1":[unique,duplicates]}
    refusals={}
    fixed=load(EXAMPLES/"client.cj1")
    fixed["project"]["id"]="protocolClient"
    fixed["modules"]=[{"id":"app","types":[],"imports":["search"],"functions":[
        {"id":"run","public":True,"version":1,"params":[],"result":"U8","effects":[],
         "blocks":[{"id":"entry","params":[],"ops":[{"op":"call","id":"v","function":"search.protocol","args":[]}],
                    "term":{"op":"return","value":"v"}}]}]}]
    fixed_input=work/"protocol-client.cj1"
    fixed_input.write_bytes(raw(fixed))
    def direct(lock,revision):
        exe=work/("protocol-"+revision)
        client(exe,lock,source=fixed_input)
        run=subprocess.run([exe],input=b"",capture_output=True,timeout=15)
        expect((run.returncode,run.stdout,run.stderr)==(9,b"",b""),"direct client "+revision)
        return {"exit":run.returncode,"elf":sha(exe.read_bytes()),"source":sha(fixed_input.read_bytes())}
    observations["directV1"]=direct(client_lock,"v1")
    installed=store/"inventory/1.0.0.aulib"
    authentic=installed.read_bytes()
    altered_body=load(first)
    altered_body["bodies"]["search.advance"]["blocks"][0]["ops"][0]["value"]=2
    installed.write_bytes(raw(altered_body))
    try:
        refusals["tamper"]=receipt(client(before,client_lock,denied="PackageContentMismatch"))
        expect(product(before)==initial,"failed build changed V1 publication")
    finally:
        installed.write_bytes(authentic)
    incomplete=load(first)
    del incomplete["bodies"]["search.find"]
    missing=work/"missing.aulib"
    missing.write_bytes(raw(incomplete))
    refusals["requiredBody"]=receipt(install(missing,denied="MissingPackageBody"))
    incomplete=load(support)
    del incomplete["units"][0]["functions"]
    malformed=work/"partial-unit.aulib"
    malformed.write_bytes(raw(incomplete))
    refusals["incompleteUnit"]=receipt(install(malformed,denied="InvalidPackage"))
    incompatible=load(first)
    incompatible["profile"]["abi"]="linux-sysv-amd64.incompatible/2"
    bad=work/"wrong-abi.aulib"
    bad.write_bytes(raw(incompatible))
    refusals["abi"]=receipt(install(bad,denied="PackageProfileMismatch"))
    short=load(client_lock)
    del short["packages"]["coreTraits"]
    partial=work/"missing-transitive.lock"
    partial.write_bytes(raw(short))
    refusals["transitive"]=receipt(client(before,partial,denied="PackageLockClosure"))
    expect(product(before)==initial,"incomplete closure changed accepted ELF")
    # A legitimate but incompatible public interface can build independently.
    # Refuse the update while retaining the previous lock and artifact.
    altered=load(EXAMPLES/"inventory.cj1")
    search=next(m for m in altered["modules"] if m["id"]=="search")
    fn=next(f for f in search["functions"] if f["id"]=="protocol")
    fn["result"]=fn["blocks"][0]["ops"][0]["type"]="U32"
    descriptor=load(EXAMPLES/"inventory.json")
    descriptor.update(source="breaking.cj1",version="2.0.0")
    (work/"breaking.cj1").write_bytes(raw(altered))
    (work/"breaking.json").write_bytes(raw(descriptor))
    broken=work/"breaking.aulib"
    pack(work/"breaking.json",broken,deps)
    install(broken)
    refusals["publicSignature"]=receipt(pin("inventory@2.0.0",client_lock,True,"PackagePublicIncompatible"))
    expect(v1_lock.read_bytes()==client_lock.read_bytes(),"failed public update overwrote lock")
    # The client cannot name a nonpublic provider function, including a private
    # implementation whose body is delivered for generic specialization.
    private=load(EXAMPLES/"client.cj1")
    run=next(f for m in private["modules"] for f in m["functions"] if f["id"]=="run")
    run["blocks"][0]["ops"].append({"op":"call","id":"outside","function":"search.advance","args":["limit"]})
    secret=work/"private.cj1"
    secret.write_bytes(raw(private))
    refusals["privateCall"]=receipt(client(before,client_lock,source=secret,denied="InvisibleDefinition"))
    expect(product(before)==initial,"invalid call changed accepted ELF")
    v2=pack(EXAMPLES/"inventory-v2.json",last,deps)
    install(last)
    expect(v1["package"]["id"]==v2["package"]["id"] and v1["package"]["publicID"]==v2["package"]["publicID"]
           and v1["package"]["genericID"]!=v2["package"]["genericID"] and v1["package"]["contentHash"]!=v2["package"]["contentHash"],
           "implementation changed public identity or retained generic/body identity")
    client(before,client_lock)
    expect(product(before)==initial,"new release changed pinned V1")
    observations["pinnedAfterInstall"]=observe(before,[9,0,0,7],0,[1,1,0])
    refusals["implicitUpdate"]=receipt(pin("inventory@1.1.0",client_lock,False,"PackageUpdateRequired"))
    expect(client_lock.read_bytes()==v1_lock.read_bytes(),"implicit update changed pin")
    pin("inventory@1.1.0",client_lock,True)
    observations["directV2"]=direct(client_lock,"v2")
    after=work/"client"
    client(after,client_lock)
    updated=product(after)
    expect(initial["dataFlow"]["specializationKey"]!=updated["dataFlow"]["specializationKey"],"stale specialization key")
    expect(initial["artifactHash"]!=updated["artifactHash"],"new generic code missing")
    observations["v2"]=[observe(after,[5,0,7],0,[1,1,0]),observe(after,[9,0,0,7],0,[1,2,0])]
    # Repeat from only the two delivered files, client document and lock.
    clean=work/"clean"
    clean.mkdir()
    install(support,clean/"store")
    install(last,clean/"store")
    clean_lock=clean/"client.lock"
    clean_lock.write_bytes(client_lock.read_bytes())
    (clean/"client.cj1").write_bytes((EXAMPLES/"client.cj1").read_bytes())
    replay=clean/"client"
    client(replay,clean_lock,clean/"store",clean/"client.cj1")
    checkfiles=["",".manifest.json",".build/semantic-plan.json",".build/module.oir",".build/module.mir",
                ".build/carrier.cj1",".build/runtime-link.json",".build/dependencies.json"]
    equal={}
    for suffix in checkfiles:
        left=Path(str(after)+suffix).read_bytes()
        expect(left==Path(str(replay)+suffix).read_bytes(),"clean build: "+suffix)
        equal[suffix or "ELF"]=sha(left)
    observations["clean"]=observe(replay,[9,0,0,7],0,[1,2,0])
    return {"format":"AURA.Core1.LibraryAcceptance/1","status":"Accepted","v1":v1,"v2":v2,
            "lockV1":load(v1_lock),"lockV2":load(client_lock),"observations":observations,
            "rejected":refusals,"cleanMatches":equal,"clientV1":initial,"clientV2":updated}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",type=Path,default=ROOT/"build/core1/r9/compiler/core1c")
    p.add_argument("--products",type=Path,default=OUT)
    p.add_argument("--report",type=Path,default=ROOT/"evidence/core1/r9-a3.json")
    args=p.parse_args()
    target=args.products.absolute()
    target.parent.mkdir(parents=True,exist_ok=True)
    work=Path(tempfile.mkdtemp(prefix=".library-run-",dir=target.parent))
    result=scenario(work,args.compiler)
    (work/"accepted.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    if target.exists() and not (target.is_symlink() and (target/"accepted.json").is_file()):
        raise ValueError("reserved release link: "+str(target))
    with tempfile.TemporaryDirectory(dir=target.parent) as transaction:
        stage=Path(transaction)/"next"
        stage.symlink_to(os.path.relpath(work,target.parent),target_is_directory=True)
        os.replace(stage,target)
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_bytes((work/"accepted.json").read_bytes())
    print(f"Accepted 2 pinned releases, {len(result['rejected'])} refusals, {len(result['cleanMatches'])} clean outputs")


if __name__=="__main__":
    main()
