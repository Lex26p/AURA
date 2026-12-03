"""Exercise coordinator-only effects hidden behind two ordinary AURA calls."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha
from r15_atomics import cli, execute


def application():
    project = load(ROOT/"examples/concurrency/atomic-places.cj1")
    module = project["modules"][0]
    module["atomics"] = [["sum", "AtomicU64", 8, 0]]
    def function(name, params, body):
        return {"id":name, "params":params, "result":"U64", "locals":[], "body":body}
    module["functions"] = [
        function("leaf", [["x","U64"]], [["return", ["+", "x", 41]]]),
        function("indirect", [["x","U64"]], [["return", ["call", "leaf", "x"]]]),
        function("worker", [["x","U64"]], [
            ["do", ["atomic.fetchAdd", "publish.sum", "Relaxed", ["call", "indirect", "x"]]],
            ["return",0]]),
        function("main", [], [["write", ["workers.run",2,"worker"]],
                              ["write", ["atomic.load","publish.sum","Acquire"]], ["return",0]]),
    ]
    return project


def main():
    base = application()
    cases = {
        "sealed-snapshot-write": ([], ["do",["snapshot.set",0,0]], "snapshot.set"),
        "r14-dma-close": ([["device","DmaBuffer"]], ["do",["dma.close","device"]], "machine.device"),
        "r13-provider": ([], ["do",["region.provider",0]], "region.provider.op"),
        "collect-coordinator-obligation": ([["owner","TransferOwner"]],
                                          ["set","owner",["resource.collect",17]], "resource.collect"),
    }
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        safe = work/"safe.cj1"
        image = work/"published"
        safe.write_text(json.dumps(base))
        code, inspected = cli("inspect",safe)
        assert code == 0 and inspected["status"]=="Accepted", inspected
        code, good = cli("build",safe,"--output",image)
        assert code == 0 and good["published"],good
        original = sha(image)
        initial = execute(image)
        assert initial == [0,83],initial
        def inspect(case):
            locals_, instruction, normalized = cases[case]
            bad = deepcopy(base)
            leaf = bad["modules"][0]["functions"][0]
            leaf["locals"] = locals_
            leaf["body"].insert(0,instruction)
            path = work/(case+".cj1")
            path.write_text(json.dumps(bad))
            code, rejected = cli("inspect",path)
            diagnostic = rejected["diagnostics"][0]
            assert code and diagnostic["code"]=="WorkerAffinity" and diagnostic["detail"]==["leaf",normalized],(case,rejected)
            return case,diagnostic
        with ThreadPoolExecutor(max_workers=2) as pool:
            rejected = dict(pool.map(inspect,cases))
        code, failure = cli("build",work/"r14-dma-close.cj1","--output",image)
        assert code and not failure["published"] and sha(image)==original and execute(image)==initial,failure
        code, repeated = cli("build",safe,"--output",image)
        assert code == 0 and repeated["published"] and sha(image)==original and execute(image)==initial,repeated
    receipt={"status":"Accepted","test":sha(Path(__file__)),"transitiveRejections":rejected,
             "calculator":{"workers":2,"elf":original,"resultWords":initial,"preservedAfterRefusal":True}}
    (ROOT/"evidence/core1/r15-affinity.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print("Accepted compiler worker-affinity checks and verified the runnable version after rejection")


if __name__ == "__main__":
    main()
