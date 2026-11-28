"""Build R6 from the sealed R5 driver/ELF and verify the origin of every linked unit."""
import json
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
from zipfile import ZipFile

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
POLICY = HERE/"task-policy.cj1"
R5_HOST = HERE/"bootstrap-inputs/r5-host.zip"
R5_PACKAGE = ROOT/"evidence/core1/r5-products.zip"
R5_MANIFEST = ROOT/"evidence/core1/r5-compiler.manifest.json"
R5_HOST_SHA = "sha256:7f198ab270ffd9c78b54dfa13efa3c8c307fcff2e9e9fa0f71fcb100767ed2e2"
R5_PACKAGE_SHA = "sha256:7cc7eb4f2a2db4f15ad07834744a0308e5a2a8d1a15469b495a89f1583fbceab"
R5_BUILD = "sha256:080612bc7b5c531cc4f08913cdd58fe30b7f12627e7b3673a00960ded7c1c886"
STAGE2 = ARCHIVE/"evidence/bootstrap/w8.10/aura-stage2"
LAUNCH = ROOT/"tools/core0-stage2"
UNITS = (("core1", SOURCE, "app"), ("generics", GENERIC, "generics"), ("memory", MEMORY, "memory"),
         ("allocation", ALLOCATION, "allocation"))


def sources():
    return (*(source for _,source,_ in UNITS), POLICY, TRANSPORT)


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


def accepted_host(workdir):
    host = workdir/"producer"
    checked(sha(bounded(R5_HOST))==R5_HOST_SHA and sha(bounded(R5_PACKAGE))==R5_PACKAGE_SHA,"sealed R5 inputs")
    with ZipFile(R5_HOST) as archive:
        archive.extractall(host)
    (host/"archive").symlink_to(ARCHIVE.parent, target_is_directory=True)
    # The accepted namespace launcher locates its archive relative to $0.
    # Invoke the identical launcher at the real checkout path so its bwrap
    # destination is a directory, not a symlink inside the temporary host.
    launch = host/"tools/core0-stage2"
    checked(bounded(launch)==bounded(LAUNCH),"R5 Stage 2 launcher")
    launch.write_text("exec sh "+shlex.quote(str(LAUNCH))+' "$@"\n',encoding="utf8")
    binary = host/"r5"
    with ZipFile(R5_PACKAGE) as archive:
        binary.write_bytes(archive.read("compiler/core1c"))
        raw = archive.read("compiler/core1c.manifest.json")
    binary.chmod(0o755)
    Path(str(binary)+".manifest.json").write_bytes(raw)
    m = json.loads(raw)
    checked(raw==bounded(R5_MANIFEST) and m["buildID"]==R5_BUILD and sha(bounded(binary))==m["artifactHash"]
            and m["bootstrap"]==compiler_release(STAGE2),"R5 compiler and ancestry")
    return host,binary,m


def r5_build(host,compiler,source,output,report):
    proc = subprocess.run(["sh",host/"aura","build",source,"--compiler",compiler,"--output",output],
                          capture_output=True,timeout=600)
    report.write_bytes(proc.stdout)
    if proc.returncode:
        raise RuntimeError("R5 build failed for "+source.name+": "+(proc.stderr or proc.stdout).decode(errors="replace")[:1000])
    checked(json.loads(proc.stdout)["status"]=="Accepted","R5 did not accept "+source.name)


def compile_policy(work,host,compiler,previous):
    directory = work/"tasks"
    directory.mkdir()
    image = directory/"policy"
    r5_build(host,compiler,POLICY,image,directory/"r5-driver.json")
    receipt = bounded(directory/"policy.manifest.json")
    program = parse(receipt)
    checked(program["compiler"]["buildID"]==previous["buildID"] and
            program["compiler"]["artifactHash"]==previous["artifactHash"] and
            program["sourceHash"]==sha(wire(parse(bounded(POLICY)))) and
            program["artifactHash"]==sha(bounded(image)),"R5-produced policy")
    ir = directory/"policy.build"
    carrier = ir/"carrier.cj1"
    physical = parse(bounded(ir/"backend.manifest.json"))
    checked(sha(bounded(carrier))==program["intermediates"]["carrier.cj1"] and
            physical["buildID"]==program["backend"]["buildID"],"R5 lowering identity")
    # R5's public Core1 bundle ships the carrier and object hashes. Its Core0
    # build route also exposes the sealed relocatable objects for final linking.
    materialized = directory/"object-image"
    r5_build(host,compiler,carrier,materialized,directory/"object-driver.json")
    m = parse(bounded(directory/"object-image.manifest.json"))
    checked(m==physical and sha(bounded(materialized))==program["artifactHash"],"materialized R5 objects")
    unit, = [u for u,o in m["units"].items() if o==["auraR6Policy","policy"]]
    obj = directory/"object-image.build"/(unit+".o")
    checked(sha(bounded(obj))==m["objects"][obj.name],"task unit object")
    return obj,{"language":"Core1/1","source":POLICY.name,"sourceHash":sha(bounded(POLICY)),
                "r5ProgramBuildID":program["buildID"],"r5ProgramManifest":sha(receipt),
                "object":m["objects"][obj.name],"backendBuildID":m["buildID"],"producerBuildID":previous["buildID"]}


def finish(workdir: Path,previous,policy):
    """Link inherited units and the new R5-generated code into one compiler."""
    w = Path(workdir).resolve()
    producer = compiler_release(STAGE2)
    objects, receipts = [], {}
    for name, source, module in UNITS:
        obj, receipts[name] = verified_object(w/name, source, module, producer)
        checked(receipts[name]["object"]==previous["unitReceipts"][name]["object"],"inherited R5 object "+name)
        objects.append(obj)
    obj,receipts["tasks"] = policy
    objects.append(obj)
    cc = shutil.which("cc")
    checked(cc is not None,"Linux C transport compiler")
    cc = Path(cc).resolve()
    flags = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,--build-id=none"]
    binary = w/"core1c"
    subprocess.run([cc,*flags,TRANSPORT,*objects,"-o",binary],check=True)
    version = subprocess.check_output([binary,"--version"],text=True).strip()
    checked(version=="AURA Core1 Compiler R6/1; producer Core1 R5/1","compiler transport identity")
    manifest = {
        "format":"AURA.Core1.CompilerBuild/1",
        "compilerVersion":"R6/1","implementationProfile":"Core0 RC1 + Core1/1","targetLanguageProfile":"Core1/1",
        "capabilities":{"closed-sums":1,"generics":1,"slices":1,"allocation":1,"tasks":1,"async":1,"channels":1},
        "bootstrap":producer,
        "producer":{"compilerVersion":"R5/1","buildID":previous["buildID"],"artifactHash":previous["artifactHash"],
                    "hostArchive":R5_HOST_SHA,"releasePackage":R5_PACKAGE_SHA},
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
    host,compiler,previous = accepted_host(workdir)
    policy = compile_policy(workdir,host,compiler,previous)
    for name,source,_ in UNITS:
        unit_dir = workdir/name
        unit_dir.mkdir(exist_ok=True)
        report = unit_dir/"core0-driver.json"
        r5_build(host,compiler,source,unit_dir/"compiler-unit",report)
    return finish(workdir,previous,policy)
