"""Compare the compiler rebuilt from source with the sealed native producer used by R10."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_contracts import ROOT,load,sha

CODE=ROOT/"native/core1-compiler"
sys.path.insert(0,str(CODE))
import cli
import bootstrap
from publication import file_hash


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reconstruction",type=Path,help="inspect an existing source rebuild with its original sidecars")
    args=parser.parse_args()
    evidence=ROOT/"evidence/core1"
    package=evidence/"r9-products.zip"
    accepted=load(evidence/"r9-compiler.manifest.json")
    assert sha(package)==bootstrap.R9_PACKAGE_SHA
    with ZipFile(package) as archive:
        original_unit=json.loads(archive.read("compiler/bootstrap/core1.manifest.json"))
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        if args.reconstruction:
            image=args.reconstruction
            local=load(Path(str(image)+".manifest.json"))
            unit=load(Path(str(image)+".build/core1.manifest.json"))
        else:
            image,local=bootstrap.produce(work/"reconstruction")
            unit=load(work/"reconstruction/core1/compiler-unit.manifest.json")
        installed=work/"installed/core1c"
        cli.install_producer(installed)
        active=load(Path(str(installed)+".manifest.json"))
        assert accepted==active and cli.pinned_compiler(installed,{"project":{"requires":[]}})[1]==accepted
        assert local["artifactHash"]==sha(image)==sha(installed)==bootstrap.R9_IMAGE
        hashes=lambda m:{k:r["object"] for k,r in m["unitReceipts"].items()}
        assert hashes(accepted)==hashes(local) and accepted["inputs"]==local["inputs"] and accepted["producer"]==local["producer"]
        changes={k:{"r9":v,"local":unit["tools"][k]} for k,v in original_unit["tools"].items() if v!=unit["tools"][k]}
        result={"status":"Accepted","originalBuildID":accepted["buildID"],"localRebuildID":local["buildID"],
                "finalELF":file_hash(image),"r9Release":sha(package),"publishedProducer":active["buildID"],
                "identicalObjects":hashes(local),"w5ChangedTools":changes,
                "w5ChangedIntermediates":[k for k,v in original_unit["intermediates"].items() if unit["intermediates"].get(k)!=v]}
    (evidence/"r10-producer.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted",result["publishedProducer"],sorted(changes))


if __name__=="__main__":
    main()
