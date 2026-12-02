"""Build R9 from the sealed R7 driver/ELF and verify the origin of every linked unit."""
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
SYSTEM = HERE/"system-policy.cj1"
R6_HOST = HERE/"bootstrap-inputs/r6-host.zip"
R6_PACKAGE = ROOT/"evidence/core1/r6-products.zip"
R6_MANIFEST = ROOT/"evidence/core1/r6-compiler.manifest.json"
R6_HOST_SHA = "sha256:64a6047869e45519ec9922ca2bba3a67e6cb96ba78206439b0c43ef7a4cff327"
R6_PACKAGE_SHA = "sha256:1be5c47b33265906a15eb224d3413cf559578990256a5a93e0be057958609026"
R6_BUILD = "sha256:276b1733ad6707799aac999260b0192a4d9cbb9a7cc8ba21ddbf6a248252a11d"
R6_IMAGE = "sha256:10f104d536fec4fb7dffc1151390cdc275c4d3245ca6f6a8e4fde4d19c3313cc"
FLOW = HERE/"flow-policy.cj1"
R7_HOST = HERE/"bootstrap-inputs/r7-host.zip"
R7_PACKAGE = ROOT/"evidence/core1/r7-products.zip"
R7_MANIFEST = ROOT/"evidence/core1/r7-compiler.manifest.json"
R7_HOST_SHA = "sha256:64551f7f4051b502c12536c0f507da802e6ebda1156ca3db8e750cdb73212869"
R7_PACKAGE_SHA = "sha256:ba8f77ca46071dbf7ec57ec53a169e5f080a04a73edef7c954416257e8a74f6d"
R7_BUILD = "sha256:12603c539dec5d2be15faf0baf1f746af2c1deab7e913a36b6da4e7a401c4e60"
R7_IMAGE = "sha256:9ddb83c88f23c6ddb00464d652ed22bf5a17286d80d43d889fb1a3b21a44417d"
R9_BUILD = "sha256:c775e1b672ef8b7823e7124d556a29c7853006aa512582f7e2f6d669af47b072"
R9_IMAGE = "sha256:5763da4ce94acffc78e5a2280cd081d9b2c2355f4dc8d2fc40ad74003a448613"
R9_PACKAGE_SHA = "sha256:a318858b9331ed75f49cbde55127c7c9404c5b7baa31f39a13bc26e489be0867"
STAGE2 = ARCHIVE/"evidence/bootstrap/w8.10/aura-stage2"
LAUNCH = ROOT/"tools/core0-stage2"
UNITS = (("core1", SOURCE, "app"), ("generics", GENERIC, "generics"), ("memory", MEMORY, "memory"),
         ("allocation", ALLOCATION, "allocation"))


def sources():
    return (*(source for _,source,_ in UNITS), POLICY, SYSTEM, FLOW, TRANSPORT)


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
    checked(sha(bounded(R7_HOST))==R7_HOST_SHA and sha(bounded(R7_PACKAGE))==R7_PACKAGE_SHA,"sealed R7 inputs")
    with ZipFile(R7_HOST) as archive:
        archive.extractall(host)
    (host/"archive").symlink_to(ARCHIVE.parent, target_is_directory=True)
    # The accepted namespace launcher locates its archive relative to $0.
    # Invoke the identical launcher at the real checkout path so its bwrap
    # destination is a directory, not a symlink inside the temporary host.
    launch = host/"tools/core0-stage2"
    checked(bounded(launch)==bounded(LAUNCH),"R7 Stage 2 launcher")
    launch.write_text("exec sh "+shlex.quote(str(LAUNCH))+' "$@"\n',encoding="utf8")
    binary = host/"r7"
    with ZipFile(R7_PACKAGE) as archive:
        binary.write_bytes(archive.read("compiler/core1c"))
        raw = archive.read("compiler/core1c.manifest.json")
    binary.chmod(0o755)
    Path(str(binary)+".manifest.json").write_bytes(raw)
    m = json.loads(raw)
    checked(raw==bounded(R7_MANIFEST) and m["buildID"]==R7_BUILD and sha(bounded(binary))==m["artifactHash"]
            and m["bootstrap"]==compiler_release(STAGE2),"R7 compiler and ancestry")
    return host,binary,m


def r7_build(host,compiler,source,output,report):
    proc = subprocess.run(["sh",host/"aura","build",source,"--compiler",compiler,"--output",output],
                          capture_output=True,timeout=600)
    report.write_bytes(proc.stdout)
    if proc.returncode:
        raise RuntimeError("R7 build failed for "+source.name+": "+(proc.stderr or proc.stdout).decode(errors="replace")[:1000])
    checked(json.loads(proc.stdout)["status"]=="Accepted","R7 did not accept "+source.name)


def compile_policy(work,host,compiler,previous,name,source,project):
    directory = work/name
    directory.mkdir()
    image = directory/"policy"
    r7_build(host,compiler,source,image,directory/"r7-driver.json")
    receipt = bounded(directory/"policy.manifest.json")
    program = parse(receipt)
    checked(program["compiler"]["buildID"]==previous["buildID"] and
            program["compiler"]["artifactHash"]==previous["artifactHash"] and
            program["sourceHash"]==sha(wire(parse(bounded(source)))) and
            program["artifactHash"]==sha(bounded(image)),"R7-produced policy")
    ir = directory/"policy.build"
    carrier = ir/"carrier.cj1"
    physical = parse(bounded(ir/"backend.manifest.json"))
    checked(sha(bounded(carrier))==program["intermediates"]["carrier.cj1"] and
            physical["buildID"]==program["backend"]["buildID"],"R7 lowering identity")
    # R7's public Core1 bundle ships the carrier and object hashes. Its Core0
    # build route also exposes the sealed relocatable objects for final linking.
    materialized = directory/"object-image"
    r7_build(host,compiler,carrier,materialized,directory/"object-driver.json")
    m = parse(bounded(directory/"object-image.manifest.json"))
    checked(m==physical and sha(bounded(materialized))==program["artifactHash"],"materialized R7 objects")
    unit, = [u for u,o in m["units"].items() if o==[project,"policy"]]
    obj = directory/"object-image.build"/(unit+".o")
    checked(sha(bounded(obj))==m["objects"][obj.name],"task unit object")
    return obj,{"language":"Core1/1","source":source.name,"sourceHash":sha(bounded(source)),
                "r7ProgramBuildID":program["buildID"],"r7ProgramManifest":sha(receipt),
                "object":m["objects"][obj.name],"backendBuildID":m["buildID"],"producerBuildID":previous["buildID"]}


def finish(workdir: Path,previous,policies):
    """Link inherited units and the new R7-generated code into one compiler."""
    w = Path(workdir).resolve()
    producer = compiler_release(STAGE2)
    objects, receipts = [], {}
    for name, source, module in UNITS:
        obj, receipts[name] = verified_object(w/name, source, module, producer)
        checked(receipts[name]["object"]==previous["unitReceipts"][name]["object"],"inherited R7 object "+name)
        objects.append(obj)
    for key,(obj,receipt) in policies.items():
        receipts[key] = receipt
        objects.append(obj)
    checked(receipts["tasks"]["object"]==previous["unitReceipts"]["tasks"]["object"],"inherited R7 task object")
    checked(receipts["system"]["object"]==previous["unitReceipts"]["system"]["object"],"inherited R7 system object")
    cc = shutil.which("cc")
    checked(cc is not None,"Linux C transport compiler")
    cc = Path(cc).resolve()
    flags = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-no-pie","-Wl,--build-id=none"]
    binary = w/"core1c"
    subprocess.run([cc,*flags,TRANSPORT,*objects,"-o",binary],check=True)
    version = subprocess.check_output([binary,"--version"],text=True).strip()
    checked(version=="AURA Core1 Compiler R9/1; producer Core1 R7/1","compiler transport identity")
    manifest = {
        "format":"AURA.Core1.CompilerBuild/1",
        "compilerVersion":"R9/1","implementationProfile":"Core0 RC1 + Core1/1","targetLanguageProfile":"Core1/1",
        "capabilities":parse(bounded(ROOT/"evidence/core1/r9-compiler.manifest.json"))["capabilities"],
        "bootstrap":producer,
        "producer":{"compilerVersion":"R7/1","buildID":previous["buildID"],"artifactHash":previous["artifactHash"],
                    "hostArchive":R7_HOST_SHA,"releasePackage":R7_PACKAGE_SHA},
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
    policies = {name:compile_policy(workdir,host,compiler,previous,name,source,project)
                for name,source,project in (("tasks",POLICY,"auraR6Policy"),("system",SYSTEM,"auraR7Policy"),("flow",FLOW,"auraR9Policy"))}
    for name,source,_ in UNITS:
        unit_dir = workdir/name
        unit_dir.mkdir(exist_ok=True)
        report = unit_dir/"core0-driver.json"
        r7_build(host,compiler,source,unit_dir/"compiler-unit",report)
    return finish(workdir,previous,policies)
