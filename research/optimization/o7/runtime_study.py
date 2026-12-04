"""Isolate GCC function/data sectioning of one Q4 Runtime object under section GC."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from inputs import BASE, DEST, ROOT, check, load, save, sha
from inventory import measure
from link import LINK, command, input_docs, run_link
from r19_workers import qualify


def observation(folder,functions):
    product=measure(folder/"program",functions)
    with TemporaryDirectory(prefix="aura-o7-run-") as temp:
        runs=[qualify(folder/"program",n,list(range(1,9)),Path(temp)) for n in (1,4)]
    return {"elf":product["sha256"],"elfBytes":product["bytes"],"loadFileSum":product["loadFileSum"],
            "loadMemSum":product["loadMemSum"],"text":product["sections"][".text"]["size"],
            "applicationFunctions":len(product["applicationPresent"]),"absent":product["applicationAbsent"],
            "elfRelocations":product["relocations"],
            "tls":[[s["filesz"],s["memsz"]] for s in product["segments"] if s["type"]=="TLS"],
            "workers":[{"threads":r["workerCount"],"observedThreads":len(r["kernelTIDs"]),"slots":len(r["slotTrace"]),
                        "output":r["output"],"exit":r["exit"]} for r in runs]}


def main():
    ir,manifest,link,_,machine=input_docs("q4")
    reference=LINK/"q4/gc-retain-unknown"
    target=LINK/"q4/gc-runtime-worker-sections"
    target.mkdir(parents=True,exist_ok=True)
    control=load(DEST/"o7-link.json")["conservative"]["q4"]
    check(sha(reference/"program")==control["elf"],"conservative control")
    unit="execution-workers.o"
    for obj in link["linkOrder"]:
        if obj!=unit:
            shutil.copyfile(reference/obj,target/obj)
    compiler=Path(shutil.which("cc")).resolve(strict=True)
    source=ROOT/"runtime/execution_workers.c"
    provenance=load(ir/"provenance.json")["environment"]
    check(sha(compiler)==provenance["tools"]["cc"] and
          sha(source)==provenance["repo"]["runtime/execution_workers.c"],"archived compiler and C source")
    flags=link["workerCCFlags"]
    def compile_with(extra):
        command([compiler,*flags,*extra,source,"-o",unit],target)
        return sha(target/unit)
    old=compile_with([])
    check(old==link["objectHashes"][unit]==sha(reference/unit),"unmodified C object")
    extra=["-ffunction-sections","-fdata-sections"]
    new=compile_with(extra)
    check(old!=new,"sectioned C object")
    run_link(control["driverCommand"],target)
    before,after=[observation(p,machine["functions"]) for p in (reference,target)]
    check(not before["absent"] and not after["absent"] and before["workers"]==after["workers"],"Q4 behavior")
    check(before["elfRelocations"]==after["elfRelocations"] and before["tls"]==after["tls"],"TLS/relocations")
    removed=[l for l in (target/"link.stderr").read_text().splitlines()
             if "removing unused section" in l and unit in l]
    receipt={"format":"AURA.O7.RuntimeExperiment/1","baseline":BASE,"inputBuild":manifest["buildID"],
             "unit":unit,"src":sha(source),"cc":sha(compiler),"flags":flags,"extra":extra,
             "beforeObject":{"sha256":old,"bytes":(reference/unit).stat().st_size},
             "afterObject":{"sha256":new,"bytes":(target/unit).stat().st_size},"linkRoots":control["roots"],
             "map":sha(target/"link.map"),"archiveControl":control["ldMap"],"removedFromWorkerUnit":removed,
             "before":before,"after":after,"driver":sha(Path(__file__))}
    save(DEST/"o7-runtime.json",receipt)
    print("Q4 worker object reproduced; verified one/four threads before and after:",
          before["elfBytes"],"->",after["elfBytes"],flush=True)


if __name__=="__main__":
    main()
