"""Check the public Region Manager ELF using its wire protocol, OS limits and file contents."""
import argparse
import hashlib
import json
import resource
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, sha

REQUEST = struct.Struct("<8Q")
EVENT = struct.Struct("<4Q")
WORD = struct.Struct("<Q")
PAGE = 4096
MAGIC = int.from_bytes(b"AURAREG1", "little")
MAX = (1 << 64) - 1
IMAGE = ROOT / "build/core1/r13/region-manager"
STATUS = dict(zip(("Ok", "Null", "Type", "Alignment", "Origin", "Stale", "Space", "Bounds",
                   "Overflow", "Permission", "LinuxError", "InvalidSize", "OutOfMemory", "Borrowed",
                   "Pending", "Uncertain", "Consumed", "Busy"), range(18)))


class Run:
    def __init__(self, image, work, *, mode=1, length=PAGE, resize=2*PAGE, seed=73,
                 alignment=PAGE, provider=0, file_provider=0, offset=16, exit_code=0, limit=None):
        self.request = [mode, length, resize, seed, alignment, provider, file_provider, offset]
        def set_limit():
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        result = subprocess.run([image], cwd=work, input=REQUEST.pack(*self.request), capture_output=True,
                                timeout=30, preexec_fn=set_limit if limit is not None else None)
        assert result.returncode == exit_code and not result.stderr, (self.request, result.returncode, result.stderr)
        self.exit = exit_code
        self.events = list(EVENT.iter_unpack(result.stdout))
        self.by_id = {event: (status, a, b) for event, status, a, b in self.events}
        assert len(self.by_id) == len(self.events), self.events

    def event(self, event, status, a=None, b=None):
        actual = self.by_id[event]
        assert actual[0] == STATUS[status], (self.request, event, status, actual)
        assert a is None or actual[1] == a, (self.request, event, a, actual)
        assert b is None or actual[2] == b, (self.request, event, b, actual)
        return actual[1:]

    def closed(self):
        self.event(50, "Ok", 0, 0)

    def receipt(self):
        return {"request": self.request, "exit": self.exit, "events": self.events}


def anon(image, work, cases):
    for name, length, resize, provider, offset, size_status, check_status in (
        ("anonymous-grow", PAGE, PAGE*3, 0, PAGE-8, "Ok", "Ok"),
        ("anonymous-shrink", PAGE*3, PAGE, 0, PAGE*3-4, "Ok", "Bounds"),
        ("sparse-over-4GiB", PAGE, (1<<32)+PAGE, 0, MAX, "Ok", "Overflow"),
        ("refused-resize", PAGE*2, PAGE*5, 2, 16, "OutOfMemory", "Ok"),
    ):
        seed = 0x130000000005 + len(cases)
        r = Run(image, work, length=length, resize=resize, provider=provider, seed=seed, offset=offset)
        main, _ = r.event(2, "Ok")
        r.event(10, "Ok", seed, length)
        r.event(11, check_status, offset, 8)
        scratch, same = r.event(12, "Ok")
        assert same == main and main and scratch and scratch != main
        for event, status in ((100,"Null"),(101,"Ok"),(102,"Ok"),(103,"Ok"),(104,"Ok"),
                              (105,"Ok"),(106,"Bounds"),(107,"Type"),(108,"Alignment"),
                              (109,"Origin"),(110,"Space"),(111,"Permission"),(112,"Ok"),
                              (113,"Stale"),(115,"Stale"),(116,"Stale"),(117,"Consumed")):
            r.event(event, status)
        r.event(104, "Ok", seed ^ 255)
        r.event(118, "Ok", MAGIC, (length-16)//8)
        r.event(119, "Ok", (length-16)//8, 0)
        r.event(120, "Ok", seed, 0)
        r.event(112, "Ok", seed)
        r.event(13, "Ok", seed ^ 7, scratch)
        _, moved_generation = r.event(113, "Stale", main)
        expected_len = resize if size_status == "Ok" else length
        _, new_generation = r.event(30, size_status, expected_len)
        assert (new_generation > moved_generation) if size_status == "Ok" else (new_generation == moved_generation)
        r.event(31, "Stale" if size_status == "Ok" else "Ok", main)
        r.event(32, "Ok", seed, 165)
        r.event(35, size_status, main, expected_len)
        r.event(40, "Ok", scratch, 0)
        r.event(41, "Ok", main, 0)
        r.closed()
        cases[name] = r.receipt()


def file_bytes():
    # Include unrelated guard bytes before and after the chosen field.
    data = bytearray((i*29+7) & 255 for i in range(PAGE))
    struct.pack_into("<4Q", data, 0, MAGIC, 4, 0x1122334455667788, 0x800000001301)
    return data


def files(image, work, cases):
    path = work / "region.bin"
    for name, mode, mp, fp, exit_code in (
        ("file-shared-write",2,0,0,0), ("file-read-only",3,0,0,0),
        ("failure-after-file-disposes-map",2,0,4,0), ("failure-before-file-disposes-map",2,4,0,0),
        ("unconfirmed-close",2,0,8,76),
    ):
        before=file_bytes()
        path.write_bytes(before)
        seed=0xC10C0DE
        offset=24
        r=Run(image,work,mode=mode,offset=offset,provider=mp,file_provider=fp,seed=seed,exit_code=exit_code)
        fd,_=r.event(1,"Ok")
        mapping,_=r.event(2,"Ok")
        assert fd and mapping and fd!=mapping
        r.event(20,"Borrowed",fd,0)
        r.event(21,"Ok",WORD.unpack_from(before,16)[0],PAGE)
        original=WORD.unpack_from(before,offset)[0]
        expected=bytearray(before)
        if mode==2:
            WORD.pack_into(expected,offset,original ^ seed)
        status="Ok" if mode==2 else "Permission"
        r.event(22,status,WORD.unpack_from(expected,offset)[0],3 if mode==2 else 1)
        r.event(35,status,mapping,PAGE)
        r.event(41,"Pending" if mp else "Ok",mapping,mapping if mp else 0)
        r.event(42,{0:"Ok",4:"Pending",8:"Uncertain"}[fp],fd,fd if fp else 0)
        order=[event for event, *_ in r.events if event>=40]
        if mp or fp == 4:
            r.event(43,"Ok",mapping if mp else fd,0)
        if fp == 8:
            r.event(44,"Ok",fd,1)
            r.event(50,"Uncertain",0,1)
        else:
            r.closed()
        assert order==([41,43,42,50] if mp else [41,42,43,50] if fp==4 else
                       [41,42,44,50] if fp==8 else [41,42,50]),order
        actual=path.read_bytes()
        assert actual==expected
        cases[name]={**r.receipt(),"fileBefore":hashlib.sha256(before).hexdigest(),
                     "fileAfter":hashlib.sha256(actual).hexdigest(),"changedOffset":offset if mode==2 else None}
    bad=file_bytes()
    WORD.pack_into(bad,8,MAX)
    path.write_bytes(bad)
    r=Run(image,work,mode=2)
    r.event(35,"InvalidSize")
    r.closed()
    assert path.read_bytes()==bad
    cases["invalid-file-header"]=r.receipt()
    path.write_bytes(b"short")
    r=Run(image,work,mode=2)
    r.event(1,"Ok")
    r.event(2,"Bounds",0)
    r.event(42,"Ok")
    r.closed()
    assert path.read_bytes()==b"short"
    cases["short-file-before-mmap"]=r.receipt()


def failures(image, work, cases):
    for name, options, flag in (
        ("mmap-enomem",{"length":1<<32,"limit":64<<20},"OutOfMemory"),
        ("refused-provider-create",{"provider":1},"OutOfMemory"),
        ("zero-map",{"length":0},"InvalidSize"),
        ("map-size-overflow",{"length":MAX},"Overflow"),
        ("map-misaligned",{"alignment":3},"Alignment"),
    ):
        r=Run(image,work,**options)
        _,errno=r.event(2,flag,0)
        if name=="mmap-enomem":
            assert errno==12,errno
        r.closed()
        cases[name]=r.receipt()
    missing=work/"region.bin"
    missing.unlink(missing_ok=True)
    r=Run(image,work,mode=2)
    r.event(1,"LinuxError",0,2)
    r.event(2,"LinuxError",0)
    r.closed()
    cases["open-missing"]=r.receipt()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf",type=Path,default=IMAGE)
    image=parser.parse_args().elf.resolve()
    cases={}
    with TemporaryDirectory() as temp:
        work=Path(temp)
        anon(image,work,cases)
        files(image,work,cases)
        failures(image,work,cases)
    evidence={"status":"Accepted","elf":sha(image),"test":sha(Path(__file__)),"cases":cases,
              "runs":len(cases),"events":sum(len(case["events"]) for case in cases.values())}
    (ROOT/"evidence/core1/r13-manager.json").write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n")
    print("Accepted",evidence["runs"],"native sessions and",evidence["events"],"observations")


if __name__=="__main__":
    main()
