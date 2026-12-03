"""Independently unpack the published qualification archive and verify its five R16 receipts."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from allocation_package import canonical, digest
from r16_suite import EVIDENCE, PROJECTS, ROOT, cli, load, sha


def main():
    manifest=load(EVIDENCE/"r17-build-manifest.json")
    product_archive=EVIDENCE/"r17-products.zip"
    assert manifest["archive"]==sha(product_archive) and set(manifest["products"])==set(PROJECTS)
    assert manifest["test"]==sha(ROOT/"tests/core1/r17_suite.py")
    scenarios=set()
    for record in manifest["products"].values():
        assert record["test"]==manifest["test"]
        scenarios.update(record["qualification"]["scenarios"])
    assert scenarios==set(range(1,9))
    receipts={}
    negative=set(manifest["products"]["regions"]["qualification"]["negative"])
    for suite in ("edits","incremental","protocol","compatibility","capabilities"):
        path=EVIDENCE/f"r17-{suite}.json"
        report=load(path)
        assert report["status"]=="Accepted" and report["test"]==sha(ROOT/f"tests/core1/r17_{suite}.py")
        if suite=="edits":
            negative.update(report["negative"])
        elif suite=="incremental":
            negative.update(report["tests"])
        receipts[path.name]=sha(path)
    assert negative=={str(i) for i in range(1,23)}
    indexes=EVIDENCE/"r17-index.json"
    assert set(load(indexes))==set(PROJECTS)
    receipts[indexes.name]=sha(indexes)
    with TemporaryDirectory(prefix="aura-r17-delivery-") as tmp:
        dest=Path(tmp)
        with ZipFile(product_archive) as archive:
            names=archive.namelist()
            assert len(names)==len(set(names)) and all(not Path(n).is_absolute() and ".." not in Path(n).parts for n in names)
            sums=dict(line.split("  ",1)[::-1] for line in archive.read("SHA256SUMS").decode().splitlines())
            assert set(names)==sums.keys()|{"SHA256SUMS"}
            for name,checksum in sums.items():
                assert digest(archive.read(name))=="sha256:"+checksum
            archive.extractall(dest)
        def verify(name):
            record=manifest["products"][name]
            directory=dest/name
            checked=cli("verify",directory/"program","--source",directory/"source/project.cj1","--build-id",record["buildID"])
            assert checked["artifactHash"]==record["elf"]==sha(directory/"program")
            return name,checked
        with ThreadPoolExecutor(max_workers=2) as pool:
            verified=dict(pool.map(verify,PROJECTS))
    sources=[ROOT/"aura-ai",*sorted((ROOT/"native/core1-compiler").glob("ai_*.py"))]
    tests=sorted((ROOT/"tests/core1").glob("r17_*.py"))
    result={"format":"AURA.StructuralDelivery/1","archive":manifest["archive"],"manifest":sha(EVIDENCE/"r17-build-manifest.json"),
            "status":"Accepted","entriesVerified":len(sums),"products":verified,"receipts":receipts,
            "sources":{str(p.relative_to(ROOT)):sha(p) for p in sources+tests}}
    (EVIDENCE/"r17-delivery.json").write_bytes(canonical(result)+b"\n")
    print("Accepted five extracted products and",len(sums),"archive entries")


if __name__=="__main__":
    main()
