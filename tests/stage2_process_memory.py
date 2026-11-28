"""Sample the sum of resident memory in two W8.10 build process trees on Linux."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from time import monotonic, sleep

PROC=Path("/proc")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def birth(pid):
    stat=(PROC/str(pid)/"stat").read_text()
    return int(stat[stat.rfind(")")+2:].split()[19])


def tree(root):
    pending=[root]
    visited=set()
    rows=[]
    while pending:
        pid=pending.pop()
        if pid in visited:
            continue
        visited.add(pid)
        proc=PROC/str(pid)
        try:
            lines=(proc/"status").read_text().splitlines()
            fields={k:v.strip() for line in lines for k,_,v in [line.partition(":")]}
            rss=int(fields.get("VmRSS","0 kB").split()[0])
            rows.append({"pid":pid,"name":fields["Name"],"residentKiB":rss})
            for task in (proc/"task").iterdir():
                try:
                    pending.extend(map(int,(task/"children").read_text().split()))
                except (FileNotFoundError,ProcessLookupError):
                    pass
        except (FileNotFoundError,ProcessLookupError):
            pass
    return rows


def write(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_name(path.name+".tmp")
    tmp.write_text(json.dumps(value,indent=2)+"\n",encoding="utf-8")
    tmp.replace(path)


def output_workers(exe, folders):
    found={name:[] for name in folders}
    for node in PROC.glob("[0-9]*"):
        try:
            args=(node/"cmdline").read_bytes().split(b"\0")
            if len(args)<5 or args[1]!=b"build" or b"--output" not in args:
                continue
            if (node/"exe").readlink()!=exe:
                continue
            out=Path(args[args.index(b"--output")+1].decode())
            if out.name!="unit" or not out.parent.name.isdecimal():
                continue
            for name,directory in folders.items():
                if out.parent.parent==directory/"objects":
                    found[name].append(int(node.name))
        except (FileNotFoundError,ProcessLookupError,PermissionError,IndexError):
            continue
    return found


def watch_workers(exe,folders,interval,live,output):
    records={name:{"samples":0,"maxRSSKiB":0} for name in folders}
    report={"format":"AURA.Stage2.CampaignWorkerRSS/1","startUTC":now(),"sampleIntervalSeconds":interval,
            "scope":"Compiler ELF with exact --output <campaign>/objects/<decimal unit>/unit and every descendant. "
                    "Includes separately started executors. Deduplicates PIDs and excludes build managers.",
            "metric":"Sum of sampled VmRSS; shared pages may be counted by each process.","campaigns":records}
    next_write=monotonic()
    while True:
        roots=output_workers(exe,folders)
        for name,pids in roots.items():
            rec=records[name]
            rows={row["pid"]:row for pid in pids for row in tree(pid)}
            size=sum(row["residentKiB"] for row in rows.values())
            rec["lastSampleUTC"]=now()
            rec["samples"]+=1
            if size>rec["maxRSSKiB"]:
                rec.update(maxRSSKiB=size,peakObservedUTC=now(),peakCompilerPids=pids,peakProcesses=list(rows.values()))
        if all((folder/"elf-validation.json").is_file() for folder in folders.values()):
            report["endUTC"]=now()
            write(output,report)
            return
        if monotonic()>=next_write:
            write(live,report)
            next_write=monotonic()+20
        sleep(interval)


def observe(managers,interval,live,output):
    check_at=monotonic()
    campaign={}
    for name,pid in managers.items():
        cmd=(PROC/str(pid)/"cmdline").read_bytes()
        campaign[name]={"managerPid":pid,"managerStartTicks":birth(pid),"samples":0,"maxRSSKiB":0,
                        "managerArgvSHA256":hashlib.sha256(cmd).hexdigest(),"finished":False}
    record={"format":"AURA.Stage2.ProcessTreeRSS/1","startUTC":now(),"sampleIntervalSeconds":interval,
            "scope":"Build manager plus all observed descendants, including children started by worker threads",
            "metric":"Sum of VmRSS at a sample; shared pages count once per process. Brief peaks between samples can be missed.",
            "campaigns":campaign}
    while not all(c["finished"] for c in campaign.values()):
        for c in campaign.values():
            if c["finished"]:
                continue
            pid=c["managerPid"]
            try:
                active=birth(pid)==c["managerStartTicks"]
            except (FileNotFoundError,ProcessLookupError):
                active=False
            if not active:
                c.update(finished=True,managerExitObservedUTC=now())
                continue
            rows=tree(pid)
            size=sum(row["residentKiB"] for row in rows)
            c["samples"]+=1
            c["lastSampleUTC"]=now()
            if size>c["maxRSSKiB"]:
                c.update(maxRSSKiB=size,peakObservedUTC=now(),peakProcesses=rows)
        if monotonic()>=check_at or all(c["finished"] for c in campaign.values()):
            write(live,record)
            check_at=monotonic()+20
        if not all(c["finished"] for c in campaign.values()):
            sleep(interval)
    record["endUTC"]=now()
    write(output,record)
    print({k:v["maxRSSKiB"] for k,v in campaign.items()},flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--first",type=int)
    p.add_argument("--repeat",type=int)
    p.add_argument("--producer",type=Path)
    p.add_argument("--campaigns",nargs=2,type=Path)
    p.add_argument("--interval",type=float,default=2)
    p.add_argument("--live",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    if args.interval<=0:
        p.error("a positive interval is required")
    if args.producer and args.campaigns:
        watch_workers(args.producer.resolve(),dict(zip(("first","repeat"),(p.resolve() for p in args.campaigns))),
                      args.interval,args.live,args.output)
    else:
        if not args.first or not args.repeat or args.first==args.repeat:
            p.error("two different live build managers or a producer and two campaign folders are required")
        observe({"first":args.first,"repeat":args.repeat},args.interval,args.live,args.output)
