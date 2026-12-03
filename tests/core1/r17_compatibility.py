"""Check historic package identities, a locked client, and an unchanged delivered R16 ELF."""
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical
from r16_suite import EVIDENCE,ROOT,cli,compatibility,sha
from module_delivery import observe


def main():
    with TemporaryDirectory() as temp:
        work=Path(temp)
        prior=compatibility(work)
        pins={}
        apis={}
        with ZipFile(EVIDENCE/"r9-products.zip") as archive:
            for name in ("traits","inventory-v1","inventory-v2"):
                path=work/(name+".aulib")
                path.write_bytes(archive.read("packages/"+path.name))
                request=canonical({"action":"Inspect","package":str(path),"limit":1000})
                report=json.loads(subprocess.check_output(["sh",ROOT/"aura-ai"],input=request))
                installed=cli("package","install",path,"--store",work/"store")["package"]
                assert report["result"]["package"]==installed and installed["contentHash"]==sha(path)
                pkg=json.loads(path.read_bytes())
                expected={api["id"] for api in pkg["public"]["exports"].values()}
                assert {row["id"] for row in report["result"]["items"]}==expected
                pins[name]=installed
                apis[name]=sorted(expected)
        assert pins["inventory-v1"]["publicID"]==pins["inventory-v2"]["publicID"] and apis["inventory-v1"]==apis["inventory-v2"]
        lock=work/"client.lock"
        cli("package","lock","--root","inventory@1.0.0","--store",work/"store","--output",lock)
        client=work/"client"
        compiled=cli("build",ROOT/"examples/libraries/client.cj1","--lock",lock,"--package-store",work/"store","--output",client)
        request=observe(client,[5,0,7],0,[1,1,0])
        accepted=json.loads((EVIDENCE/"r16-build-manifest.json").read_bytes())
        with ZipFile(EVIDENCE/"r16-products.zip") as archive:
            assert sha(EVIDENCE/"r16-products.zip")==accepted["archive"]
            archive.extractall(work/"r16")
        old=work/"r16/physical/program"
        old.chmod(0o755)
        historical=cli("verify",old,"--source",work/"r16/examples/physical-memory/project.cj1",
                       "--build-id",accepted["products"]["physical"]["buildID"])
        result={"status":"Accepted","prior":prior,"packages":pins,"exportIDs":apis,"client":compiled["buildID"],
                "lock":sha(lock),"observed":request,"r16Verification":historical,"test":sha(Path(__file__))}
    (EVIDENCE/"r17-compatibility.json").write_bytes(canonical(result)+b"\n")
    print("Accepted historic source routes, locked package client and original R16 receipt")


if __name__=="__main__":
    main()
