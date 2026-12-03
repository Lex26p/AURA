"""Preserve the verified ELF, manifest, compiler products and input CJ1 together."""
from pathlib import Path

from allocation_package import write_archive
from r16_suite import EVIDENCE, load, sha


def archive(case,source,image):
    inputs=[source,*(source.parent/m["source"] for m in load(source)["modules"] if "source" in m)]
    files={f"{case}/source/{p.name}":p.read_bytes() for p in inputs}
    files[f"{case}/program"]=image.read_bytes()
    files[f"{case}/program.manifest.json"]=Path(str(image)+".manifest.json").read_bytes()
    for part in Path(str(image)+".build").iterdir():
        files[f"{case}/program.build/{part.name}"]=part.read_bytes()
    dest=EVIDENCE/f"r19-{case}-products.zip"
    write_archive(dest,files)
    return sha(dest)
