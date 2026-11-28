"""Capture the checked native W1 output once for each real Stage 0 compilation unit."""
import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))

from native.stage1.build import tasks
from native.stage1.front_cache import read_handoff, tool_id
from native.stage1.project import load as closure
from native.stage1.wide_front import loader
from w5.inputs import open_project
from w5.support import bounded, sha, wire


def worker(tool,output,identity):
    global wide, directory, producer
    wide, directory, producer = loader(tool), output, identity


def store(index, group, raw):
    key = sha(raw)
    with TemporaryDirectory(prefix="aura-w1-unit-") as where:
        work = Path(where)
        source = work/"unit.cj1"
        source.write_bytes(raw)
        start = perf_counter()
        result = wide(source)
        duration = round(1000*(perf_counter()-start),2)
        actual = result.export_result()
        reference = open_project(source,work).export_result()
        if reference != actual:
            raise ValueError(("native / Bootstrap frontend mismatch",index,group,key,sha(actual),sha(reference)))
        receipt = wire({"format":"AURA.Stage0FrontendHandoff/1","tool":producer,"source":key,
                        "revision":result.revision,"root":result.root,"frontend":sha(actual),
                        "reference":sha(reference),"unit":index,"component":group})
        (directory/(key[7:]+".front")).write_bytes(actual)
        (directory/(key[7:]+".json")).write_bytes(receipt)
        return (key,sha(receipt)),{"unit":index,"component":group,"sourceBytes":len(raw),
                                   "frontend":sha(actual),"nativeMs":duration}


def produce(tool,directory,report,jobs,guarded=False,prior=None,index_hash=None):
    start = perf_counter()
    if jobs < 1:
        raise ValueError("jobs must be positive")
    directory.mkdir(parents=True,exist_ok=True)
    producer_id = tool_id(tool)
    if guarded:
        from native.stage1.selection import load as chosen
    else:
        chosen=closure
    projects,root,_ = chosen()
    units = tasks(projects,root)
    receipts,stats = {},[]
    eligible={}
    if prior is not None:
        index=bounded(prior/"corpus.json")
        if sha(index)!=index_hash:
            raise ValueError("previous corpus index changed")
        old=json.loads(index)
        if old["tool"]!=producer_id:
            raise ValueError("previous corpus has a different frontend profile")
        eligible=old["receipts"]
    fresh=[]
    for i,unit in enumerate(units):
        source=sha(unit[3])
        if source not in eligible:
            fresh.append((i,unit[0],unit[3]))
            continue
        _,proof=read_handoff(prior,tool,unit[3],index)
        receipts[source]=proof["receipt"]
        for suffix in (".front",".json"):
            filename=source[7:]+suffix
            shutil.copyfile(prior/filename,directory/filename)
    reused=len(receipts)
    with ProcessPoolExecutor(max_workers=jobs,initializer=worker,initargs=(tool,directory,producer_id)) as pool:
        futures = [pool.submit(store,*unit) for unit in fresh]
        for f in as_completed(futures):
            (key,receipt),row = f.result()
            receipts[key] = receipt
            stats.append(row)
            print("W1",row["unit"],row["component"],row["sourceBytes"],flush=True)
    if len(receipts)!=len(units):
        raise ValueError("duplicate source selection in compiled Mod/1 corpus")
    index = wire({"format":"AURA.Stage0FrontendCorpus/1","tool":producer_id,
                  "receipts":receipts,"units":len(receipts)})
    digest = sha(index)
    # Reopen every retained handoff through the same strict consumer.
    for unit in units:
        read_handoff(directory,tool,unit[3],index)
    pending = directory/"corpus.pending"
    pending.write_bytes(index)
    pending.replace(directory/"corpus.json")
    record = {"status":"Accepted","index":digest,"tool":producer_id,"units":len(receipts),
              "reused":reused,"parentIndex":index_hash,"selectedRevision":root["revisionID"],
              "parallelism":jobs,"wallSeconds":round(perf_counter()-start,2),
              "cases":sorted(stats,key=lambda row:row["unit"])}
    report.write_bytes(wire(record)+b"\n")
    print("Accepted",len(receipts),digest,flush=True)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--jobs",type=int,default=4)
    parser.add_argument("--guarded",action="store_true",help="select the W8.9 guarded backend revision")
    parser.add_argument("--from-corpus",type=Path)
    parser.add_argument("--from-index",help="required SHA-256 of the immutable prior corpus index")
    args=parser.parse_args()
    if bool(args.from_corpus)!=bool(args.from_index):
        parser.error("--from-corpus and --from-index are used together")
    if args.from_corpus and args.from_corpus.resolve()==args.output.resolve():
        parser.error("choose a new output directory to preserve the prior corpus")
    produce(args.tool.resolve(),args.output.resolve(),args.report.resolve(),args.jobs,args.guarded,
            args.from_corpus.resolve() if args.from_corpus else None,args.from_index)
