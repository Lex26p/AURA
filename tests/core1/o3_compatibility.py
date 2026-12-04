"""Check an R17 edit crossing the direct-return boundary and the R19 FP controls."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import r19_numeric
from o3_build import OUT, REPORT, load, sha, write
from r17_suite import Session
from r19_numeric import EVIDENCE, EXAMPLES, U64_MAX, observe


def evidence(directory):
    functions = load(directory/"program.build/lowering-map.json")["functions"]
    return next(f.get("directDestination") for f in functions.values()
                if "values.encode:body/0" in f["visited"])


def patch():
    with TemporaryDirectory(prefix="aura-o3-edit-") as tmp:
        client = Session(Path(tmp), EXAMPLES/"group-u64.cj1")
        init = client.call("Init", source=str(client.origin))
        previous = client.directory
        fn = client.find("encode", "function")
        ret, = [r for r in client.ops(fn) if r["name"]=="return"]
        change = {"op":"replace","target":ret["id"],"expect":{"hash":ret["hash"]},
                  "value":["return",["+","v.n",1]]}
        assert evidence(previous) and sha(previous/"program")==sha(OUT/"candidate/q1/program")
        preview = client.call("Validate", changes=[change])
        assert not preview["published"] and client.directory==previous
        accepted = client.call("Patch", changes=[change], compareFull=True,
                               reason="Return the next U64 from values.encode")
        verified = client.call("Verify")
        assert accepted["incremental"]["reference"]["identical"]
        assert accepted["artifactHash"]==verified["artifactHash"]==sha(client.directory/"program")
        assert evidence(client.directory) is None and evidence(previous)
        assert init["artifactHash"]!=accepted["artifactHash"]
        words = [3,U64_MAX,2,5,1,7,2,3]
        return {"requests":client.events,"change":change,"base":init["buildID"],"baseELF":init["artifactHash"],"edited":verified,
                "incremental":accepted["incremental"],"initialProof":evidence(previous),
                "editedProof":evidence(client.directory),
                "baseIO":observe(previous/"program",words,[0,2,1,7,2,8]),
                "editedIO":observe(client.directory/"program",words,[0,2,1,8,2,9])}


def floating(case):
    _, row = r19_numeric.qualify(case,False)
    image = r19_numeric.OUT/case/"program"
    with ZipFile(EVIDENCE/("r19-"+case+"-products.zip")) as archive:
        for leaf in ("program","program.build/structured.o","program.build/structured.s"):
            assert (image.parent/leaf).read_bytes()==archive.read(case+"/"+leaf),leaf
    return {"buildID":row["buildID"],"elf":row["elf"],"verified":row["verified"],
            "identicalToR19":["ELF","ET_REL","structured.s"],"observations":row["observed"]}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,default=REPORT/"o3-compatibility.json")
    args = parser.parse_args()
    r19_numeric.OUT = OUT/"fp-controls"
    result = {"patch":patch(),"floating":{case:floating(case) for case in ("fp","q1-f64")}}
    write(args.output,result)
    print("Accepted R17 direct-to-fallback edit and FP controls",flush=True)
