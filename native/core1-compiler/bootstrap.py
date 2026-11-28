"""Build the Core0 implementation with the accepted archived Stage 2 and attach its Linux transport."""
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARCHIVE = ROOT/"archive/core0-rc1"
sys.path.insert(1,str(ARCHIVE))
from native.driver.toolchain import build_id as unit_build_id, validation_id as unit_validation_id
from native.stage2.identity import compiler_release
from w5.support import bounded, parse, sha, wire

SOURCE = HERE/"compiler.cj1"
GENERIC = HERE/"generic.cj1"
MEMORY = HERE/"memory.cj1"
ALLOCATION = HERE/"allocation.cj1"
TRANSPORT = HERE/"transport.c"
STAGE2 = ARCHIVE/"evidence/bootstrap/w8.10/aura-stage2"
LAUNCH = ROOT/"tools/core0-stage2"
UNITS = (("core1", SOURCE, "app"), ("generics", GENERIC, "generics"), ("memory", MEMORY, "memory"),
         ("allocation", ALLOCATION, "allocation"))


def sources():
    return (*(source for _,source,_ in UNITS), TRANSPORT)


def checked(condition, detail):
    if not condition:
        raise ValueError("Core1BootstrapIdentity: "+detail)


def verified_object(w, source_file, module, producer):
    """Bind one module object to its distinct Stage 2 source and component receipt."""
    unit = w/"compiler-unit"
    products = w/"compiler-unit.build"
    unit_receipt = bounded(w/"compiler-unit.manifest.json")
    m = parse(unit_receipt)
    report = parse(bounded(w/"core0-driver.json"))
    source = parse(bounded(source_file))
    checked(producer["generation"]==2 and report["compiler"]==producer==m["components"]["stage2"],
            "Stage 2 identity")
    checked(report["status"]=="Accepted" and not report["reused"] and
            all(v=="Accepted" for v in report["stages"].values()),"fresh native stage results")
    checked(report["adapterAudit"]["pythonProducerCalls"]==report["adapterAudit"]["nativeLibraryLoads"]==0,
            "native production route")
    checked(sha(bounded(unit))==report["artifactHash"]==m["artifactHash"] and
            m["buildID"]==unit_build_id(m)==report["buildID"] and
            m["validationID"]==unit_validation_id(m)==report["validationID"],"W5 build and validation")
    captured = bounded(products/"sources.json")
    checked(m["revision"]==source["revisionID"] and parse(captured)==[source] and
            sha(captured)==m["sourceHash"],"canonical Core0 compiler project")
    index, = [k for k,owner in m["units"].items() if owner==["auraCore1Compiler",module]]
    obj = products/(index+".o")
    checked(sha(bounded(obj))==m["objects"][obj.name],"implementation object")
    receipt = {
        "source":source_file.name,"sourceBytes":source_file.stat().st_size,
        "sourceHash":sha(bounded(source_file)),"sourceRevision":source["revisionID"],
        "w5Manifest":sha(unit_receipt),"buildID":m["buildID"],"validationID":m["validationID"],
        "owner":m["units"][index],"object":m["objects"][obj.name],"stages":report["stages"],
        "adapterAudit":report["adapterAudit"],
    }
    return obj,receipt


def finish(workdir: Path):
    """Link the independently sealed Core0 modules into one compiler."""
    w = Path(workdir).resolve()
    producer = compiler_release(STAGE2)
    objects, receipts = [], {}
    for name, source, module in UNITS:
        obj, receipts[name] = verified_object(w/name, source, module, producer)
        objects.append(obj)
    cc = shutil.which("cc")
    checked(cc is not None,"Linux C transport compiler")
    cc = Path(cc).resolve()
    flags = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,--build-id=none"]
    binary = w/"core1c"
    subprocess.run([cc,*flags,TRANSPORT,*objects,"-o",binary],check=True)
    version = subprocess.check_output([binary,"--version"],text=True).strip()
    checked(version=="AURA Core1 Compiler R5/1; implementation Core0 RC1","compiler transport identity")
    manifest = {
        "format":"AURA.Core1.CompilerBuild/1",
        "compilerVersion":"R5/1","implementationProfile":"Core0 RC1","targetLanguageProfile":"Core1/1",
        "capabilities":{"closed-sums":1,"generics":1,"slices":1,"allocation":1},
        "bootstrap":producer,
        "inputs":{p.name:sha(bounded(p)) for p in sources()},
        "unitReceipts":receipts,
        "transportCompiler":{"version":subprocess.check_output([cc,"--version"],text=True).splitlines()[0],
                             "sha256":sha(bounded(cc)),"flags":flags},
        "artifactHash":sha(bounded(binary)),
    }
    manifest["buildID"] = sha(b"aura:core1-compiler:build:1\0"+wire(manifest))
    return binary,manifest


def produce(workdir: Path):
    workdir = Path(workdir).resolve()
    workdir.mkdir(parents=True,exist_ok=True)
    for name,source,_ in UNITS:
        unit_dir = workdir/name
        unit_dir.mkdir(exist_ok=True)
        report = unit_dir/"core0-driver.json"
        compiled = subprocess.run(["sh",LAUNCH,"build",source,"--output",unit_dir/"compiler-unit",
                                   "--clean","--diagnostics",report],capture_output=True)
        if compiled.returncode:
            message = compiled.stdout.decode(errors="replace") or compiled.stderr.decode(errors="replace")
            raise RuntimeError(f"archived Stage 2 exited {compiled.returncode} on {name}: {message}")
    return finish(workdir)
