"""Exercise the checked atomic places through the public R15 compiler and native ELF."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha


PROJECT = ROOT / "examples/concurrency/atomic-places.cj1"
OUTPUT = ROOT / "build/core1/r15/atomics"
SCALARS = {"U8":8, "I8":8, "U16":16, "I16":16, "U32":32, "I32":32,
           "U64":64, "I64":64, "USize":64, "ISize":64, "Bool":8}


def cli(*args):
    p = subprocess.run(["sh", ROOT/"aura", *args], capture_output=True, timeout=240)
    assert not p.stderr, (p.args, p.stderr)
    return p.returncode, json.loads(p.stdout)


def build(source, dest):
    code, receipt = cli("build", source, "--output", dest)
    assert code == 0 and receipt["artifactHash"] == sha(dest), receipt
    return receipt["buildID"]


def execute(path):
    p = subprocess.run([path], capture_output=True, timeout=20)
    assert p.returncode == 0 and not p.stderr, (p.returncode, p.stderr)
    return [word for word, in struct.iter_unpack("<Q", p.stdout)]


def matrix():
    """Build ordinary CJ1 test vectors; signed expectations use LP64 modulo arithmetic."""
    model = load(PROJECT)
    mod = model["modules"][0]
    mod["functions"] = []
    mod["atomics"] = []
    expected = []
    calls = []
    for scalar,bits in SCALARS.items():
        width = bits // 8
        boolean = scalar == "Bool"
        signed = scalar.startswith("I")
        mask = (1 << bits)-1
        maximum = True if boolean else mask >> signed
        place = "publish.cell" + scalar
        mod["atomics"].append(["cell"+scalar, "Atomic"+scalar, width, maximum])
        fname = "probe"+scalar
        calls.append(["do", ["call", fname]])
        body = []

        def literal(n):
            if boolean:
                return bool(n)
            value = int(n) & mask
            if signed and value >> (bits-1):
                value -= 1 << bits
            return ["int", scalar, str(value)]

        def observed(expr, want):
            number = len(expected) + 1
            body.append(["if", ["==", expr, want], [["write",number]], [["write",0]]])
            expected.append(number)

        observed(["atomic.load", place, "Acquire"], literal(maximum))
        if not boolean:
            observed(["atomic.fetchAdd", place, "Relaxed", literal(1)], literal(maximum))
            observed(["atomic.fetchSub", place, "AcquireRelease", literal(1)], literal(maximum+1))
        observed(["atomic.exchange", place, "Release", literal(0)], literal(maximum))
        body.append(["do", ["atomic.store", place, "SequentiallyConsistent", literal(1)]])
        observed(["atomic.fetchAnd", place, "Acquire", literal(0)], literal(1))
        observed(["atomic.fetchOr", place, "Relaxed", literal(1)], literal(0))
        observed(["atomic.fetchXor", place, "SequentiallyConsistent", literal(1)], literal(1))
        for wanted, previous, changed in [(1,0,False),(0,0,True)]:
            body.append(["set","cas",["atomic.compareExchange",place,"AcquireRelease","Acquire",literal(wanted),literal(1)]])
            observed("cas.observed", literal(previous))
            observed("cas.exchanged", changed)
        observed(["atomic.load",place,"SequentiallyConsistent"], literal(1))
        body.extend([["do", ["atomic.store",place,"Release",literal(0)]], ["return"]])
        mod["functions"].append({"id":fname,"params":[],"result":"Unit",
                                 "locals":[["cas","AtomicCompare"+scalar]],"body":body})
    mod["functions"].append({"id":"main","params":[],"result":"U64","locals":[],"body":[*calls,["return",0]]})
    return model, expected


def disassemble(path, label):
    return subprocess.check_output(["objdump","-d","-M","intel","--disassemble="+label,path],
                                   text=True, timeout=20)


def machine_code(image):
    obj = Path(str(image)+".build")/"structured.o"
    results = {}
    for scalar,bits in SCALARS.items():
        assembly = disassemble(obj,"aura_place_"+("probe"+scalar).encode().hex())
        size = {8:"BYTE",16:"WORD",32:"DWORD",64:"QWORD"}[bits]
        place = rf"\b{size} PTR \[rdx\]"
        assert re.search(r"lock cmpxchg\s+"+place,assembly),scalar
        assert re.search(r"\bxchg\s+"+place,assembly),scalar
        assert re.search(r",\s*"+place,assembly) and re.search(r"\bmov\s+"+place,assembly),scalar
        assert len(re.findall(r"lock xadd\s+"+place,assembly)) == (0 if scalar=="Bool" else 2),scalar
        assert not re.search(r"\b[mls]fence\b",assembly),scalar
        # The linked position comes from RIP-relative LEA in the declaration's accessor.
        getter = disassemble(image,"aura_execution_atomic_"+("publish.cell"+scalar).encode().hex())
        address = re.search(r"\blea\s+rax,.*#\s*(?:0x)?([0-9a-f]+)",getter)
        assert address and int(address[1],16) % (bits//8) == 0,scalar
        results[scalar] = {"bits":bits,"naturallyAligned":True,
                           "lockedXadd":0 if scalar=="Bool" else 2,
                           "lockedCmpxchg":len(re.findall(r"lock cmpxchg\s+"+place,assembly)),
                           "hardwareFence":False}
    return results


def rejections(work):
    empty=load(PROJECT)
    member=empty["modules"][0]
    member["atomics"]=[["cell","AtomicU64",8,0]]
    member["functions"]=[{"id":"main","params":[],"result":"U64","locals":[],"body":[["return",0]]}]
    cases={
        "load-release":("AtomicOrder",["atomic.load","publish.cell","Release"]),
        "store-acquire":("AtomicOrder",["atomic.store","publish.cell","Acquire",1]),
        "failure-release":("AtomicFailureOrder",["atomic.compareExchange","publish.cell","Release","Release",0,1]),
        "failure-stronger":("AtomicFailureOrder",["atomic.compareExchange","publish.cell","Release","Acquire",0,1]),
        "unknown-order":("AtomicOrder",["atomic.fetchAdd","publish.cell","Volatile",1]),
        "wrong-operand":("StructuredTypeMismatch",["atomic.exchange","publish.cell","Relaxed",False]),
        "ordinary-read":("UnknownLocal","publish.cell"),
        "uninitialized":("AtomicUninitialized",["cell","AtomicU64",8]),
        "misaligned":("AtomicAlignment",["cell","AtomicU64",4,0]),
        "unavailable-width":("AtomicWidth",["cell","AtomicU128",16,0]),
        "initializer-range":("AtomicInitializer",["cell","AtomicI8",1,128]),
        "bool-add":("AtomicOperation",["atomic.fetchAdd","publish.cell","Relaxed",True]),
    }
    def trial(entry):
        label,(error,action)=entry
        m=deepcopy(empty)
        mod=m["modules"][0]
        if isinstance(action,list) and action[0]=="cell":
            mod["atomics"]=[action]
        else:
            if label=="bool-add":
                mod["atomics"]=[["cell","AtomicBool",1,False]]
            mod["functions"][0]["body"].insert(0,["do",action])
        path=work/(label+".cj1")
        path.write_text(json.dumps(m))
        code,receipt=cli("inspect",path)
        assert code and receipt["diagnostics"][0]["code"]==error,(label,receipt)
        return label,error
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(trial,cases.items()))


def main():
    OUTPUT.mkdir(parents=True,exist_ok=True)
    published = OUTPUT/"publication"
    publication_id = build(PROJECT,published)
    # Independent executions each start with fresh static state.
    publications = [execute(published) for _ in range(4)]
    assert publications == [[0,4096,4294967336]]*4, publications
    model,want = matrix()
    source = OUTPUT/"matrix.cj1"
    source.write_text(json.dumps(model,sort_keys=True,indent=2)+"\n")
    image = OUTPUT/"matrix"
    matrix_id = build(source,image)
    got = execute(image)
    assert got == want,(got,want)
    with TemporaryDirectory() as folder:
        negatives = rejections(Path(folder))
    result={"status":"Accepted","project":sha(PROJECT),"test":sha(Path(__file__)),
            "elf":sha(published),"buildID":publication_id,"publicationRuns":publications,
            "matrix":{"source":sha(source),"elf":sha(image),"buildID":matrix_id,"checkedWords":len(got),
                      "code":machine_code(image)},"rejections":negatives}
    (ROOT/"evidence/core1/r15-atomics.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("Accepted native atomics",len(got),"observations and",len(negatives),"rejected models")


if __name__ == "__main__":
    main()
