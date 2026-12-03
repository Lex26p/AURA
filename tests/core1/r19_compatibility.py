"""Selected old binary, IR and source routes plus independent R19 schema admission."""
from copy import deepcopy
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from jsonschema import Draft202012Validator
from r16_suite import ROOT, EVIDENCE, cli, compatibility, load, sha
from allocation_package import canonical, digest
from module_delivery import observe


def schemas():
    path=ROOT/"schemas/core1.json"
    schema=load(path)
    Draft202012Validator.check_schema(schema)
    gate=Draft202012Validator(schema)
    checked={}
    for name in ("flow/scalar-numbers.cj1","flow/group-u64.cj1","flow/group-f64.cj1",
                 "memory-regions/tree-project.cj1","libraries/system/alpha.cj1",
                 "libraries/system/beta.cj1","libraries/system/client.cj1","libraries/system/values.cj1",
                 "virtual-memory/project.cj1","physical-memory/project.cj1","process-scheduler/squares-project.cj1"):
        source=ROOT/"examples"/name
        model=load(source)
        for row in model["modules"]:
            if "source" in row or "example" in row:
                module=source.parent/row["source"] if "source" in row else ROOT/"examples"/row["example"]
                row.clear()
                row.update(load(module))
        error=next(gate.iter_errors(model),None)
        assert error is None,(name,list(error.absolute_path),error.message[:300])
        checked[name]=sha(source)
        if name in ("flow/scalar-numbers.cj1","memory-regions/tree-project.cj1","libraries/system/alpha.cj1"):
            cap={"flow/scalar-numbers.cj1":"scalar-fp","memory-regions/tree-project.cj1":"nominal-generics",
                 "libraries/system/alpha.cj1":"library-modules"}[name]
            bad=deepcopy(model)
            bad["project"]["requires"]=[v for v in bad["project"]["requires"] if v["id"]!=cap]
            del bad["project"]["catalogs"][cap]
            assert not gate.is_valid(bad),(name,cap)
    return {"schema":sha(path),"admitted":checked,"rejectedMissing":["scalar-fp","nominal-generics","library-modules"]}


def main():
    accepted=schemas()
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        prior=compatibility(work)
        # Install and execute one original flow/Mod/1 client from its published bytes.
        with ZipFile(EVIDENCE/"r9-products.zip") as archive:
            for name in ("traits","inventory-v1"):
                pkg=work/(name+".aulib")
                pkg.write_bytes(archive.read("packages/"+pkg.name))
                cli("package","install",pkg,"--store",work/"store")
        lock=work/"client.lock"
        cli("package","lock","--root","inventory@1.0.0","--store",work/"store","--output",lock)
        im=work/"client"
        built=cli("build",ROOT/"examples/libraries/client.cj1","--lock",lock,"--package-store",work/"store","--output",im)
        old_client=observe(im,[5,0,7],0,[1,1,0])
        # Read the previously released R17 archive and run a genuine old image.
        release=load(EVIDENCE/"r17-build-manifest.json")
        archive=EVIDENCE/"r17-products.zip"
        assert sha(archive)==release["archive"]
        product=release["products"]["physical"]
        with ZipFile(archive) as z:
            raw=z.read("physical/program")
            assert digest(raw)==product["elf"]
        old=work/"r17-pmm"
        old.write_bytes(raw)
        old.chmod(0o755)
        from struct import pack
        observation=product["observed"]
        expected=b"".join(pack("<Q",word) for reply in observation["replies"] for word in reply)
        proc=subprocess.run([old],input=b"".join(pack("<Q",w) for w in observation["inputWords"]),capture_output=True)
        assert (proc.returncode,proc.stdout,proc.stderr)==(observation["exit"],expected,b"")
    record={"status":"Accepted","test":sha(Path(__file__)),"schemas":accepted,"historic":prior,
            "r9":{"buildID":built["buildID"],"observed":old_client},"r17":{"elf":product["elf"],"words":len(expected)//8}}
    (EVIDENCE/"r19-compatibility.json").write_bytes(canonical(record)+b"\n")
    print("Accepted pinned old inputs, R2 IR, Mod/1 client, archived R17 ELF and R19 schemas")


if __name__=="__main__":
    main()
