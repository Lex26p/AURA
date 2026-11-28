"""Qualify the build-only W1 resource profile against W8.5 and the W1 bootstrap."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from native.frontend.api import load as registered
from native.stage1.build import tasks
from native.stage1.project import load as closure
from native.stage1.wide_front import CAPACITY, loader
from w1.wire import Failure, cj1
from w5.inputs import open_project
from w5.support import sha


def study(directory):
    wide = loader(directory)
    result = {"profile": json.loads((directory/"profile.json").read_bytes()), "cases": {}}
    cases = result["cases"]
    fixture = ROOT/"w5/examples/F-modules.cj1"
    with TemporaryDirectory(prefix="aura-front-profile-") as tmp:
        work = Path(tmp)
        source = work/"input.cj1"
        def acceptance(label, reference, candidate):
            start = perf_counter()
            a, b = reference(), candidate()
            if a.export_result() != b.export_result():
                raise ValueError(f"{label}: exported W2 inputs differ")
            cases[label] = {"status":"Accepted", "frontend":sha(b.export_result()),
                            "elapsedMs": round(1000*(perf_counter()-start),2)}

        def rejection(read):
            try:
                read()
            except Failure as fault:
                return tuple(fault.item.get(key) for key in
                             ("code", "revision", "module", "definition", "node", "field"))
            raise ValueError("input was unexpectedly accepted")

        acceptance("registeredSmall", lambda:registered(fixture,mode="native"), lambda:wide(fixture))
        altered = json.loads(fixture.read_bytes())
        altered["revision"]["changeID"] += "-changed"
        for label, raw in (("invalid", b"{"),("integerRange", b'{"n":4294967296}'),
                           ("staleRevision",cj1.wire(altered))):
            source.write_bytes(raw)
            original, current = rejection(lambda:registered(source,mode="native")), rejection(lambda:wide(source))
            if original != current:
                raise ValueError((label,original,current))
            cases[label] = {"status":"Rejected","diagnostic":current}
        source.write_bytes(b" "*(CAPACITY+1))
        error = rejection(lambda:wide(source))
        if error[0] != "ResourceLimitExceeded":
            raise ValueError(error)
        cases["outsideProfile"] = {"status":"Rejected","diagnostic":error,"inputBytes":CAPACITY+1}

        projects, root, _ = closure()
        units = tasks(projects, root)
        for name in ("driver", "backend"):
            choices = [(i,u) for i,u in enumerate(units) if u[0]==name]
            index, unit = max(choices,key=lambda item:len(item[1][3]))
            raw = unit[3]
            source.write_bytes(raw)
            # This assertion pins the actual failure at the registered default profile.
            narrow = rejection(lambda:registered(source,mode="native"))
            if narrow[0] != "ResourceLimitExceeded":
                raise ValueError(narrow)
            acceptance(name,lambda:open_project(source,work),lambda:wide(source))
            cases[name].update(unit=index,sourceHash=sha(raw),sourceBytes=len(raw),
                               narrowDiagnostic=narrow[0])
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    result = study(args.tool.resolve())
    data = json.dumps(result,indent=2,sort_keys=True)+"\n"
    args.output.write_text(data,encoding="utf-8",newline="\n")
    print(data,end="")
