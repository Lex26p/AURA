"""Recheck the O8 machine delta and the ordinary R19 grouped-data client under SH2."""
import argparse
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_package import canonical, check
from o8_qualification import direct_destination
from r16_suite import ROOT, cli, load, sha
from r19_numeric import groups


def regressions():
    cases = direct_destination()
    historical = load(ROOT/"evidence/optimization/o8-inputs.json")["history"]["changedELFExplanation"]
    check(cases == historical, "O8 evidence")
    r19 = load(ROOT/"evidence/core1/r19-numeric.json")["products"]["q1-u64"]
    source = ROOT/r19["source"]
    check(sha(source) == r19["sourceHash"], "Q1 exact source")
    with TemporaryDirectory(prefix="sh2-ordinary-control-") as tmp:
        work = Path(tmp)
        reference = work/"reference"/"program"
        image = work/"candidate"/"program"
        for path in (reference, image):
            path.parent.mkdir()
        owner = cli("build", source, "--output", reference)
        candidate = cli("build", source, "--output", image)
        authorized_id = owner["buildID"]
        verified = cli("verify", image, "--source", source, "--build-id", authorized_id)
        result = groups(image, False)
        expected = cases["Q1/U64"]["elf"][1]
        check(result == r19["observed"] and sha(image) == sha(reference) == expected, "four Q1 cases")
        check(owner["artifactHash"] == candidate["artifactHash"] == verified["artifactHash"] == expected
              and authorized_id == candidate["buildID"] == verified["buildID"], "independent release identity")
        manifest = load(Path(str(image)+".manifest.json"))
        check("sh2Control" not in manifest and "sh2-module.json" not in manifest["intermediates"], "ordinary route")
        return {"format":"AURA.SH2.Regression/1", "status":"Accepted", "ordinaryProduct":"Q1/U64",
                "expectedELF":expected, "observedELF":sha(image), "trustedReferenceBuildID":authorized_id,
                "project":r19["source"], "sourceHash":sha(source), "verified":verified, "wireCases":result,
                "referenceMeaning":"SH2 ordinary producer, separate clean output; independent R16 on candidate",
                "environment":{"LC_ALL":"C","PYTHONHASHSEED":"11","AURA_SH2_COMPONENT":None},
                "commands":[["sh","aura","build","$PROJECT","--output","$REFERENCE"],
                            ["sh","aura","build","$PROJECT","--output","$OUTPUT"],
                            ["sh","aura","verify","$OUTPUT","--source","$PROJECT","--build-id","$TRUSTED_PRODUCT_BUILD_ID"]],
                "returns":[0,0,0], "archivedDirectDestination":cases,
                "omitted":["R19 FP matrix, Q2-Q8 system-client matrix",
                           "O2-O7 timing campaigns and Q4 link experiments"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.environ.pop("AURA_SH2_COMPONENT", None)
    result = regressions()
    args.output.parent.mkdir(exist_ok=True, parents=True)
    args.output.write_bytes(canonical(result)+b"\n")
    print("SH2 ordinary Q1 execution, O8 machine delta and R16 release verification passed.")
