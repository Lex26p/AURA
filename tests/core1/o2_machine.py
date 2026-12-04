"""Compare the archived O1 and working machine verifiers on the same qualified G01 product."""
import dis
import json
import linecache
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from types import ModuleType
from unittest.mock import patch
from zipfile import ZipFile

from allocation_package import canonical, digest
from r16_suite import EVIDENCE, ROOT, load, sha
import r16_native
import r19_listing
from frontend import Diagnostic


BASE = "e76f885cdb66fb796fa3dbb4a69bedc5937e05d6"
NAMES = ("consistency_machine", "consistency_operands", "consistency_native")


def original_verifier():
    """Load just the three reference verification modules; keep the same tools and product."""
    modules = {}
    with patch.dict(sys.modules):
        for name in NAMES:
            path = f"native/core1-compiler/{name}.py"
            filename = BASE+":"+path
            source = subprocess.check_output(["git", "show", filename], cwd=ROOT).decode()
            linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
            module = ModuleType(name)
            module.__file__ = filename
            modules[name] = sys.modules[name] = module
            exec(compile(source,filename,"exec"),module.__dict__)
    return tuple(modules[name] for name in NAMES)


def measured_counts(modules, folder, plan, sir, image):
    """Count executed owner comparisons/lookups. Timing is taken in a separate run."""
    machine,operands,native = modules
    counts = dict.fromkeys(("fullSlices","fullSliceBytes","sectionViews","rangeComparisons","rangeBytes",
                            "ownerComparisons","indexBuilds","indexInsertions","indexLookups"),0)
    real_data = machine.elf.File.data
    real_read = machine.read_machine

    def data(obj,name):
        result = real_data(obj,name)
        if sys._getframe(1).f_code is real_read.__code__:
            counts["fullSlices"] += 1
            counts["fullSliceBytes"] += len(result)
        return result

    class ObservedRootView:
        def __init__(self,raw):
            self.view = memoryview(raw)
            assert self.view.readonly

        def __getitem__(self,key):
            counts["sectionViews"] += 1
            return self.view[key]

    def measured_read(work):
        obj,labels,rows = real_read(work)
        ranges = [[number,section,offset,code.hex()] for number,(section,offset,code,_,_) in rows.items()]
        counts["rangeComparisons"] = len(ranges)
        counts["rangeBytes"] = sum(len(row[2]) for row in rows.values())
        counts["rangeDigest"] = digest(canonical(ranges))
        return obj,labels,rows

    # Restrict monitoring to the four operations of interest in the verifier.
    # Python 3.12+ inlines the original list comprehension into inspect_function.
    markers = (("e[3]==op","COMPARE_OP","ownerComparisons"),
               ("edges_by_owner={}","BUILD_MAP","indexBuilds"),
               ("edges_by_owner.setdefault","LOAD_ATTR","indexInsertions"),
               ("op_edges=edges_by_owner.get","LOAD_ATTR","indexLookups"))
    watched = {}
    code_objects = (operands.inspect_function.__code__,native.observe.__code__)
    for code in code_objects:
        for ins in dis.get_instructions(code):
            line = linecache.getline(code.co_filename,ins.positions.lineno or 0)
            for fragment,opcode,counter in markers:
                if fragment in line and ins.opname==opcode:
                    if counter=="indexInsertions" and ins.argval!="setdefault":
                        continue
                    watched[code,ins.offset] = counter
    targets = set(watched.values())
    assert targets in ({"ownerComparisons"},{"indexBuilds","indexInsertions","indexLookups"}),targets

    def instruction(code,offset):
        counter = watched.get((code,offset))
        if counter is None:
            return sys.monitoring.DISABLE
        counts[counter] += 1

    monitor = sys.monitoring
    slot = monitor.PROFILER_ID
    event = monitor.events.INSTRUCTION
    monitor.use_tool_id(slot,"AURA O2 owner operations")
    try:
        monitor.register_callback(slot,event,instruction)
        for code in code_objects:
            monitor.set_local_events(slot,code,event)
        with patch.object(machine.elf.File,"data",data), patch.object(machine,"memoryview",ObservedRootView,create=True), \
                patch.object(native,"read_machine",measured_read):
            summary = native.verify(folder,plan,sir,image)
    finally:
        for code in code_objects:
            monitor.set_local_events(slot,code,0)
        monitor.register_callback(slot,event,None)
        monitor.free_tool_id(slot)
    return {"counts":counts,"verified":summary}


def refusals(modules,folder,plan,sir,image,work):
    machine,_,native = modules
    # Reuse the R19 reassembly/relink fixtures with each verifier independently.
    with patch.object(r19_listing,"verify",native.verify), patch.object(r19_listing,"read_machine",machine.read_machine), \
            patch.object(r16_native,"observe",native.observe):
        prior = r19_listing.mutation_checks(folder,image,work)
    results = {name:row["code"] for name,row in prior["claimsAndObject"].items()}
    results.update({row["fault"]:row["diagnostic"] for row in prior["assembledSubstitutions"]})
    for name in (*native.FILES,"structured.s","structured.o"):
        shutil.copyfile(folder/name,work/name)

    def reject(label,code,detail=None):
        try:
            native.verify(work,plan,sir,image)
        except Diagnostic as error:
            assert error.code==code and (detail is None or error.detail["detail"]==detail),(label,error.detail)
            results[label] = error.code
        else:
            raise AssertionError("accepted "+label)

    obj_path = work/"structured.o"
    raw = obj_path.read_bytes()
    text = machine.elf.File(raw,1).sections[".text"]
    changed = bytearray(raw)
    for offset in (0,1,text.size-1):
        changed[text.offset+offset] ^= 1
    obj_path.write_bytes(changed)
    reject("several object bytes","StageObjectMismatch","reassembled bytes")
    with ZipFile(EVIDENCE/"r17-products.zip") as archive:
        stale = archive.read("physical/program.build/structured.o")
    assert stale!=raw
    obj_path.write_bytes(stale)
    reject("older PMM object","StageObjectMismatch","reassembled bytes")
    obj_path.write_bytes(raw)

    real_tool = machine.tool
    def shifted_boundary(args):
        report = real_tool(args)
        if args[0]!="objdump":
            return report
        lines = report.splitlines()
        for index,line in enumerate(lines):
            columns = line.split("\t")
            if len(columns)>=3 and columns[0].strip().endswith(":") and len(bytes.fromhex(columns[1]))>1:
                columns[0] = f"{int(columns[0].strip()[:-1],16)+1:x}:"
                lines[index] = "\t".join(columns)
                return "\n".join(lines)
        raise AssertionError("missing multibyte machine instruction")

    with patch.object(machine,"tool",shifted_boundary):
        reject("disassembly instruction boundary","StageObjectMismatch","listing / disassembly boundary")

    # Give just one decoded conditional edge to another existing operation.
    # Leave its source bytes, symbol, address, target and ordering untouched.
    mapping = load(folder/"lowering-map.json")
    source = (folder/"structured.s").read_text("ascii").splitlines()
    for fn in plan["functions"]:
        trace = mapping["functions"][fn["id"]]
        types = {row["id"]:row["opcode"] for row in fn["operations"]}
        for index,(begin,end,owner) in enumerate(trace["lines"]):
            line = next((i for i in range(begin,end) if source[i-1].startswith(("je ","jz "))),None)
            if line is None or types.get(owner)!="if":
                continue
            replacement = next(op for op in types if op!=owner and types[op]=="return")
            segments = ((begin,line,owner),(line,line+1,replacement),(line+1,end,owner))
            trace["lines"][index:index+1] = [row for row in segments if row[0]<row[1]]
            break
        else:
            continue
        break
    else:
        raise AssertionError("missing conditional edge")
    (work/"lowering-map.json").write_bytes(canonical(mapping))
    reject("conditional edge owner","StageControlMismatch","conditional edge count")
    return results


def main():
    old = original_verifier()
    current = tuple(sys.modules[n] for n in NAMES)
    archive = EVIDENCE/"r19-g01-products.zip"
    manifest = load(EVIDENCE/"r19-build-manifest.json")
    assert sha(archive)==manifest["archives"][archive.name]
    with TemporaryDirectory(prefix="aura-o2-machine-") as tmp:
        work = Path(tmp)
        with ZipFile(archive) as z:
            z.extractall(work)
        image = work/"physical/program"
        folder = work/"physical/program.build"
        plan,sir = (load(folder/filename) for filename in ("semantic-plan.json","sir.json"))
        versions = {"baseline":old,"candidate":current}
        rows = {}
        for label,modules in versions.items():
            directory = work/label
            directory.mkdir()
            rows[label] = measured_counts(modules,folder,plan,sir,image)
            rows[label]["rejected"] = refusals(modules,folder,plan,sir,image,directory)
        before,after = (rows[key]["counts"] for key in versions)
        for key in ("rangeDigest","rangeBytes","rangeComparisons"):
            assert before[key]==after[key],key
        assert before["fullSlices"]==before["rangeComparisons"] and before["fullSliceBytes"]>0
        assert rows["baseline"]["rejected"]==rows["candidate"]["rejected"]
        assert rows["baseline"]["verified"]==rows["candidate"]["verified"]
        summary = rows["candidate"]["verified"]
        if after["sectionViews"]:
            assert after["fullSlices"]==after["fullSliceBytes"]==0
        if after["indexBuilds"]:
            assert after["indexBuilds"]==1 and after["ownerComparisons"]==0
            assert (after["indexInsertions"],after["indexLookups"])==(summary["branches"],summary["operations"])
        # Fixed order includes two same-version pairs and interleaved pairs.
        # Time the uninstrumented native ET_REL reader and the complete verifier separately.
        series = []
        for label in ("baseline","baseline","candidate","baseline","candidate","candidate","baseline","candidate"):
            machine,_,native = versions[label]
            t0 = perf_counter_ns()
            machine.read_machine(folder)
            t1 = perf_counter_ns()
            native.verify(folder,plan,sir,image)
            t2 = perf_counter_ns()
            series.append({"variant":label,"readMachineNs":t1-t0,"verifyNs":t2-t1})
        result = {"baseline":BASE,"archive":sha(archive),"elf":sha(image),"object":sha(folder/"structured.o"),
                  "test":sha(Path(__file__)),"results":rows,"warmUninstrumented":series,
                  "candidateModules":{n:sha(ROOT/f"native/core1-compiler/{n}.py") for n in NAMES}}
    path = ROOT/"evidence/optimization/o2-machine.json"
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(canonical(result)+b"\n")
    print("Verified equal machine ranges, branch decisions and",len(rows["candidate"]["rejected"]),"refusals")


if __name__=="__main__":
    main()
