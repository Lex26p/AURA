"""Build W7's two canonical numeric subjects with the sealed compiler."""
from time import perf_counter
from pathlib import Path

from w1.wire import cj1
from w5.driver import build
from w6.common import ROOT, sha
from .numeric_inputs import operands, subject

OUT=ROOT/"w7/artifacts/numeric"


def main():
    rows=operands()
    for name,inputs in (("witness",rows[:4]),("stress",rows)):
        started=perf_counter()
        folder=OUT/name
        folder.mkdir(parents=True,exist_ok=True)
        pkg=subject("w7numeric"+name,inputs)
        path=folder/"source.cj1"
        path.write_bytes(cj1.encode(pkg))
        build(path,folder/"program",keep_intermediates=True)
        print(name,len(inputs),sha(path.read_bytes()),round(perf_counter()-started,2),flush=True)


if __name__=="__main__":
    main()
