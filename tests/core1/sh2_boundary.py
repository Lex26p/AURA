"""Replay the pre-SH2 oracle through the actual capture, host analysis and admitted native probe."""
import argparse
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from sh2_golden import ORACLE, encode, module_cases, sha
from sh2_products import ROOT, PROJECT, load, save

sys.path.insert(0,str(ROOT/"native/core1-compiler"))
import cli
import structured_build
from core1_profile import ProfileError, read_project_with_size
from frontend import Diagnostic
from sh2_control import DeclarationSnapshot, ModuleControl


def qualify(component, work):
    references = load(ORACLE)["cases"]
    directory = work/"source"
    shutil.copytree(PROJECT.parent, directory)
    project, _, size = read_project_with_size(directory/"project.cj1")
    path = directory/"map.cj1"
    original = path.read_bytes()
    image = work/"r9"
    with ZipFile(ROOT/"evidence/core1/r9-products.zip") as archive:
        image.write_bytes(archive.read("compiler/core1c"))
    assert sha(image.read_bytes()) == load(ORACLE)["r9"]
    image.chmod(0o500)
    variants = module_cases(original)
    padding = 1024*1024-len(encode(project))-sum((directory/name).stat().st_size for name in ("allocator.cj1","main.cj1"))
    variants.update(projectAtLimit=original.ljust(padding,b" "),projectOverLimit=original.ljust(padding+1,b" "))
    assert variants.keys() == references.keys()
    results = {}
    def resolve(control):
        return structured_build.resolve(project,directory,size,control=control)[0]
    for label, raw in variants.items():
        expected = references[label]
        assert sha(raw) == expected["rawSHA256"] and len(raw) == expected["bytes"]
        path.write_bytes(raw)
        control = ModuleControl(component)
        try:
            model = resolve(control)
            control.analyze(model,image)
        except (Diagnostic,ProfileError) as exc:
            diag = cli.diagnostic_record(exc)
            attachment = diag.pop("sh2", None)
            assert attachment == control.receipt
            assert [diag] == expected["diagnostics"] and exc.last_accepted == expected["lastAccepted"], (label,diag)
            actual = "Rejected"
        else:
            actual = "Accepted"
        assert actual == expected["status"]
        row = {"expected":expected["status"],"actual":actual,"rawHash":sha(raw),"bytes":len(raw),
               "first":expected["diagnostics"],"invocation":"not-started"}
        if "module" in expected:
            receipt = control.receipt
            wire = receipt["wire"]
            observation = {k:expected[k] for k in ("status","module","declarations","diagnostics","lastAccepted") if k in expected}
            assert observation == wire["observation"] and wire["rawHash"] == sha(raw), label
            assert receipt["modelHash"] == expected["canonicalSHA256"] and wire["rawBytes"] == len(raw)
            row.update(invocation="returned",metadataHash=wire["metadataHash"],modelHash=receipt["modelHash"],
                       declarationCount=len(observation["declarations"]))
        else:
            assert control.receipt is None
        results[label] = row
    path.write_bytes(original)
    old = ModuleControl(component)
    model = resolve(old)
    path.write_bytes(variants["space"])
    old.analyze(model,image)
    fresh = ModuleControl(component)
    fresh.analyze(resolve(fresh),image)
    hashes = [c.receipt["wire"]["rawHash"] for c in (old,fresh)]
    assert hashes == [sha(original),sha(variants["space"])] and old.receipt["modelHash"] == fresh.receipt["modelHash"]
    snapshot = DeclarationSnapshot()
    rows = old.receipt["wire"]["observation"]["declarations"]
    handle = snapshot.append(rows[0])
    initial = snapshot.rows.__sizeof__()
    for row in rows[1:]:
        snapshot.append(row)
    grown = snapshot.rows.__sizeof__()
    assert grown > initial and snapshot.lookup(handle) is rows[0]
    def stale(view):
        try:
            view.lookup(handle)
        except Diagnostic as exc:
            assert exc.code == "SH2StaleReference"
            return exc.code
        raise AssertionError("foreign or closed handle accepted")
    foreign = stale(DeclarationSnapshot())
    snapshot.close()
    return {"oracle":sha(ORACLE.read_bytes()),"cases":results,"sourceReplacement":{"expectedAndActual":hashes},
            "snapshot":{"first":rows[0],"tableBytesBefore":initial,"tableBytesAfter":grown,
                        "foreign":foreign,"closed":stale(snapshot)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="aura-sh2-boundary-") as directory:
        save(args.output,qualify(args.component.absolute(),Path(directory)))
    print("SH2 native boundary matched all historical module observations")
