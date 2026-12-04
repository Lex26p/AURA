"""Measure process-level Q4 costs on the same native ELF, without trace instrumentation."""
import argparse
import math
import os
from pathlib import Path
import platform
import shutil
import statistics
import struct
import subprocess
from tempfile import TemporaryDirectory

from o5_products import BASE, DEST, OUT, ROOT, load, save, sha


VALUES = tuple(range(1,9))
EXPECTED = [1,9,0,*[x*x for x in VALUES],3,7,0,9,0,0]
COUNTS = (1,2,4,6)


def distribution(values):
    ordered = sorted(values)
    return {"n":len(values),"min":ordered[0],"p50":statistics.median(ordered),
            "p95":ordered[math.ceil(0.95*len(ordered))-1],"max":ordered[-1]}


def select_cpus():
    allowed = sorted(os.sched_getaffinity(0))
    cores = {}
    for cpu in allowed:
        folder = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key = tuple((folder/name).read_text() for name in ("physical_package_id","core_id"))
        cores.setdefault(key,cpu)
    return list(dict.fromkeys([*cores.values(),*allowed]))[:6]


def execute(image,folder,count):
    source = folder/"input"
    source.write_bytes(struct.pack("<9Q",count,*VALUES))
    env = {k:v for k,v in os.environ.items() if not k.startswith("AURA_")}
    with source.open("rb") as stdin,(folder/"out").open("w+b") as stdout:
        sample=subprocess.run([folder/"measure",image],stdin=stdin,stdout=stdout,stderr=subprocess.PIPE,
                              env=env,timeout=20,check=True)
        stdout.seek(0)
        words=[v for v, in struct.iter_unpack("<Q",stdout.read())]
        assert words==EXPECTED,words
    wall,user,system,rss,voluntary,involuntary=map(int,sample.stderr.split())
    assert wall>0 and rss>0
    cpu=user+system
    return {"wallNs":wall,"cpuNs":cpu,"userNs":user,"systemNs":system,"peakRssKiB":rss,
            "voluntarySwitches":voluntary,"involuntarySwitches":involuntary,
            "jobsPerSecond":8e9/wall,"cpuNsPerJob":cpu/8}


def run(compare):
    variants = ("base","candidate") if compare else ("base",)
    affinity = os.sched_getaffinity(0)
    cpus = select_cpus()
    assert len(cpus)>=max(COUNTS)
    products = {v:load(OUT/v/"q4/product.json") for v in variants}
    runs = {str(n):[] for n in COUNTS}
    with TemporaryDirectory(prefix="aura-o5-q4-") as tmp:
        work = Path(tmp)
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-O2","-static",
                        ROOT/"tests/core1/o5_process_cost.c","-o",work/"measure"],check=True)
        runner_hash=sha(work/"measure")
        images = {}
        for v in variants:
            images[v]=work/v
            shutil.copy2(OUT/v/"q4/program",images[v])
            assert sha(images[v])==products[v]["elf"]
        os.sched_setaffinity(0,cpus)
        try:
            for n in COUNTS:
                for img in images.values():
                    execute(img,work,n)
            for block in range(4):
                for n in (COUNTS if block%2==0 else reversed(COUNTS)):
                    order = (("base","candidate") if block%2==0 else ("candidate","base")) if compare else ("base","base")
                    runs[str(n)].append({"order":order,"samples":[execute(images[v],work,n) for v in order]})
        finally:
            os.sched_setaffinity(0,affinity)
    summary = {}
    for n,rows in runs.items():
        summary[n]={}
        for v in variants:
            samples = [s for pair in rows for version,s in zip(pair["order"],pair["samples"]) if version==v]
            summary[n][v]={k:distribution([s[k] for s in samples]) for k in samples[0]}
        if not compare:
            summary[n]["pairedAAWallDeltaNs"]=[p["samples"][1]["wallNs"]-p["samples"][0]["wallNs"] for p in rows]
    for v in variants:
        for n,values in summary.items():
            speedup=summary["1"][v]["wallNs"]["p50"]/values[v]["wallNs"]["p50"]
            values[v].update(speedup=speedup,efficiency=speedup/int(n))
    tools={name:subprocess.check_output(command,text=True).splitlines()[0] for name,command in
           (("cc",["cc","--version"]),("as",["as","--version"]),("ld",["ld","--version"]),
            ("objdump",["objdump","--version"]),("libc",["getconf","GNU_LIBC_VERSION"]))}
    result={"format":"AURA.O5.Q4Cost/1","baseline":BASE,"products":products,"inputs":VALUES,
            "expectedWords":EXPECTED,"runs":runs,"summary":summary,"warmupPerConfiguration":1,
            "nativeRunner":runner_hash,"timing":"fork+exec to wait4; regular files on Linux; per-child rusage",
            "environment":{"arch":platform.machine(),"kernel":platform.release(),"python":platform.python_version(),
                           "cpus":cpus,"available":sorted(affinity),"tools":tools,
                           "cpu":next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                                      if s.startswith("model name"))}}
    save(DEST/("o5-q4-pairs.json" if compare else "o5-q4-cost.json"),result)
    print("Accepted Q4 results at 1, 2, 4 and 6 workers",flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare",action="store_true")
    run(parser.parse_args().compare)
