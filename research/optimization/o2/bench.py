"""Measure the shipping PMM build and one Q8 Patch in isolated cgroup-v2 leaves."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryFile, TemporaryDirectory
import time
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tests/core1"))
from r17_suite import Session

BASE = "e76f885cdb66fb796fa3dbb4a69bedc5937e05d6"
R19 = ROOT/"evidence/core1"
OUT = Path(os.environ.get("AURA_O2_EVIDENCE",ROOT/"evidence/optimization"))/"o2"
RESULT_BUILD = Path(os.environ.get("AURA_O2_BUILD",ROOT/"build/core1/o2"))
SCRATCH = Path(os.environ.get("AURA_O2_SCRATCH",Path("/tmp")/f"aura-o2-{os.getuid()}-{BASE[:12]}"))
EDIT = ["+", ["+", "x.n", "y.n"], 1]


def digest(data):
    return "sha256:"+hashlib.sha256(data).hexdigest()


def save(path, data):
    path.write_text(json.dumps(data,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n")


def load(path):
    return json.loads(path.read_bytes())


def group_root():
    relative = Path("/proc/self/cgroup").read_text().strip().split("::")[1]
    group = Path("/sys/fs/cgroup")/relative.lstrip("/")
    if not (group.name.startswith("run-") and group.suffix == ".scope"):
        raise RuntimeError("launch in a fresh systemd-run --user --scope -p Delegate=yes")
    monitor = group/"observer"
    monitor.mkdir()
    (monitor/"cgroup.procs").write_text(str(os.getpid()))
    (group/"cgroup.subtree_control").write_text("+memory +cpu")
    return group


def measure(group, command, request, trace):
    leaf = group/"compiler"
    leaf.mkdir()
    def enter():
        (leaf/"cgroup.procs").write_text(str(os.getpid()))
    env = os.environ.copy()
    if trace:
        trace.mkdir()
        # R16 pins imported repository modules. Keep the external measurement
        # probe outside that trust boundary in every instrumented subprocess.
        probe = SCRATCH/"observer"
        probe.mkdir(exist_ok=True)
        shutil.copyfile(HERE/"observer/sitecustomize.py",probe/"sitecustomize.py")
        env.update(PYTHONPATH=str(probe)+os.pathsep+env.get("PYTHONPATH",""),
                   AURA_O2_TRACE_DIR=str(trace))
        command = [str(ROOT/"build/core1/o2/observe-linux"),str(trace/"kernel.json"),*command]
    try:
        with TemporaryFile() as stdin, TemporaryFile() as stdout, TemporaryFile() as stderr:
            if request is not None:
                stdin.write(json.dumps(request).encode())
                stdin.seek(0)
            start = time.monotonic_ns()
            proc = subprocess.Popen(command,stdin=stdin,stdout=stdout,stderr=stderr,env=env,preexec_fn=enter)
            rss_peak = samples = widest = 0
            previous = start
            largest_gap = 0
            page = os.sysconf("SC_PAGE_SIZE")
            while proc.poll() is None:
                now = time.monotonic_ns()
                largest_gap = max(largest_gap,now-previous)
                previous = now
                pids = (leaf/"cgroup.procs").read_text().split()
                resident = 0
                for pid in pids:
                    try:
                        pages = Path("/proc",pid,"statm").read_text().split()
                        if pages:
                            resident += int(pages[1])*page
                    except (FileNotFoundError, ProcessLookupError):
                        pass
                rss_peak = max(rss_peak,resident)
                samples += 1
                widest = max(widest,len(pids))
                time.sleep(.005)
            wall = time.monotonic_ns()-start
            stdout.seek(0)
            stderr.seek(0)
            raw, err = stdout.read(),stderr.read()
            if proc.returncode or err:
                raise RuntimeError((proc.returncode,raw[-2400:],err[-2000:]))
            reply = json.loads(raw)
            assert reply["status"] == "Accepted",reply
        cpu = dict(line.split() for line in (leaf/"cpu.stat").read_text().splitlines())
        return reply, {"wallNs":wall,"cpuUs":int(cpu["usage_usec"]),"userUs":int(cpu["user_usec"]),
                       "systemUs":int(cpu["system_usec"]),"rssPeakSampleBytes":rss_peak,"samples":samples,
                       "maxSampleGapNs":largest_gap,"maxProcessesObserved":widest,
                       "cgroupMemoryPeakBytes":int((leaf/"memory.peak").read_text())}
    finally:
        leaf.rmdir()


def setup(variant):
    SCRATCH.mkdir(exist_ok=True)
    source = SCRATCH/"physical"/"project.cj1"
    source.parent.mkdir(exist_ok=True)
    with ZipFile(R19/"r19-g01-products.zip") as z:
        for name in z.namelist():
            if name.startswith("physical/source/"):
                (source.parent/Path(name).name).write_bytes(z.read(name))
    # Cache only the immutable pre-edit revision for this exact producer.
    prod = ROOT/"native/core1-compiler"
    pins = {p.name:digest(p.read_bytes()) for p in sorted(prod.glob("*.py"))}
    key = digest(json.dumps(pins,sort_keys=True).encode())[7:]
    seed = SCRATCH/("base-"+key)
    marker = seed/"request.json"
    if not marker.exists():
        seed.mkdir(exist_ok=True)
        session = Session(seed,ROOT/"examples/flow/group-u64.cj1")
        session.call("Init",source=str(session.origin))
        fn = session.find("sumValues","function")
        op = next(r for r in session.ops(fn) if r["name"]=="+")
        req = {"action":"Patch","baseRevision":session.rev,"changes":[
            {"op":"replace","target":op["id"],"expect":{"hash":op["hash"]},"value":EDIT}]}
        save(marker,req)
    return source, seed, load(marker), key


def words(image, data):
    proc = subprocess.run([image],input=b"".join(struct.pack("<Q",x) for x in data),capture_output=True,timeout=10)
    assert proc.returncode==0 and not proc.stderr
    return [x for x, in struct.iter_unpack("<Q",proc.stdout)]


def run(args):
    for label in (args.block,args.output_block or args.block):
        if not re.fullmatch(r"[a-zA-Z0-9_-]+",label):
            raise ValueError("block must be a single filename label")
    cg = group_root()
    source,seed,req,key = setup(args.variant)
    OUT.mkdir(parents=True,exist_ok=True)
    baseline = load(R19/"r19-g01.json")
    fixed = baseline["expected"]
    raw_dir = RESULT_BUILD/"trace"
    raw_dir.mkdir(parents=True,exist_ok=True)
    for mode in args.modes:
        label = f"{args.variant}-{args.block}-{mode}"
        side = SCRATCH/("full-"+args.variant+"-"+(args.output_block or args.block))
        side.mkdir(exist_ok=True)
        image = side/"program"
        if mode=="cold" and image.exists():
            raise RuntimeError("cold requires a previously unused output; choose a fresh block")
        if mode!="cold" and not image.exists():
            raise RuntimeError("warm requires an already published full build; run cold first")
        for case in ("A","B"):
            trace = (raw_dir/(label+"-"+case)) if args.trace else None
            with TemporaryDirectory(dir=SCRATCH) as tmp:
                workspace = Path(tmp)/"workspace"
                if case=="A":
                    cmd = ["sh",str(ROOT/"aura"),"build",str(source),"--output",str(image)]
                    request = None
                else:
                    shutil.copytree(seed/"workspace",workspace,symlinks=True)
                    cmd = ["sh",str(ROOT/"aura-ai"),"--workspace",str(workspace)]
                    request = req
                result,metrics = measure(cg,cmd,request,trace)
                img = image if case=="A" else workspace/"current/program"
                manifest = load(Path(str(img)+".manifest.json"))
                artifact = digest(img.read_bytes())
                ir = Path(str(img)+".build")
                mach = {f:digest((ir/f).read_bytes()) for f in ("structured.s","structured.o")}
                if case=="A":
                    actual = words(img,fixed["inputWords"])
                    assert actual==sum(fixed["replies"],[]) and artifact==baseline["elf"]
                    details = {"words":actual,"definitions":len(load(ir/"semantic-plan.json")["functions"])}
                else:
                    actual = words(img,[3,(1<<64)-1,2,5,1,7,2,3])
                    assert actual==[0,2,1,8,2,10],actual
                    details = {"words":actual,"analysis":result["result"]["analysis"],
                               "incremental":result["result"]["incremental"],"request":req,
                               "baseELF":digest((seed/"workspace/current/program").read_bytes())}
                assert result.get("result",result)["buildID"]==manifest["buildID"] and manifest["artifactHash"]==artifact
                if args.variant in ("base","all") and not trace:
                    sample = RESULT_BUILD/"products"/args.variant/case
                    sample.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(img,sample/"program")
                    shutil.copyfile(Path(str(img)+".manifest.json"),sample/"program.manifest.json")
                    for item in ("structured.s","structured.o","provenance.json","resolved.cj1",*ir.glob("input-*.cj1")):
                        part = ir/item
                        shutil.copyfile(part,sample/part.name)
                row = {"variant":args.variant,"mode":mode,"block":args.block,"case":case,
                       "hostSourcesHash":key,"sourceFiles":manifest["sourceFiles"],"buildID":manifest["buildID"],
                       "elf":artifact,"machine":mach,"metrics":metrics,"observed":details,"instrumented":bool(trace)}
                if trace:
                    summary = subprocess.check_output([sys.executable,"-B",HERE/"observe.py",trace])
                    row["trace"] = json.loads(summary)
                save(OUT/(label+"-"+case+".json"),row)
                print(label,case,f"{metrics['wallNs']/1e9:.3f}s",artifact,flush=True)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant",choices=("base","cc05","cc01","cc02","all"))
    parser.add_argument("block")
    parser.add_argument("modes",nargs="+",choices=("cold","warm","repeat"))
    parser.add_argument("--trace",action="store_true")
    parser.add_argument("--output-block",help="use the previously populated publication directory of this block")
    run(parser.parse_args())
