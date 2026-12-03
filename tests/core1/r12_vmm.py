"""Check the native four-level manager against a flat, per-address-space mapping ledger."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import struct
import subprocess

from allocation_contracts import ROOT, sha

PAGE=4096
LARGE=1<<21
HUGE=1<<30
AUTO=(1<<64)-1
LEVELS={PAGE:1,LARGE:2,HUGE:3}
SHIFT={4:39,3:30,2:21,1:12}
REPLY=struct.Struct("<16Q")


@dataclass
class Mapping:
    va:int
    pa:int
    size:int
    flags:int
    owned:bool


class Case:
    def __init__(self,name,base,pages,budget):
        self.name,self.base,self.pages,self.budget=name,base,pages,budget
        self.actions=[]

    def step(self,tag,op,space=0,va=0,arg=0,flags=0,aux=0,status=0):
        self.actions.append((tag,(op,space,va,arg,flags,aux),status))

    def packet(self):
        words=[self.base,self.pages,self.budget,len(self.actions)]
        for _,action,_ in self.actions:
            words.extend(action)
        return struct.pack("<"+"Q"*len(words),*words)


class FlatLedger:
    def __init__(self,case):
        self.case=case
        self.spaces={}
        self.branch_rights={}

    def tables(self):
        result={level:set() for level in range(1,5)}
        for ident,mappings in self.spaces.items():
            result[4].add((ident,0))
            for m in mappings:
                for level in range(LEVELS[m.size],4):
                    result[level].add((ident,m.va>>SHIFT[level+1]))
        return [len(result[level]) for level in (4,3,2,1)]

    def stats(self):
        counts=self.tables()
        leaves=[m for ms in self.spaces.values() for m in ms]
        busy=sum(counts)+sum(m.size//PAGE for m in leaves if m.owned)
        return (len(self.spaces),*counts,len(leaves),busy,self.case.pages-busy,
                *(sum(bool(m.flags&bit) for m in leaves) for bit in (2,4,8)),self.case.budget-sum(counts))

    def rights(self,ident,mapping):
        flags=mapping.flags&15
        for level in range(4,LEVELS[mapping.size],-1):
            flags&=self.branch_rights.get((ident,level,mapping.va>>SHIFT[level]),15)
        return flags

    def find(self,ident,va):
        return next((m for m in self.spaces.get(ident,[]) if m.va<=va<m.va+m.size),None)

    def observe(self,action,wanted,r):
        op,ident,va,arg,flags,aux=action
        assert r[0]==wanted,(r[0],wanted)
        payload=(0,0,0)
        m=self.find(ident,va)
        if op==4 and m and wanted in (0,9):
            allowed=(self.rights(ident,m)&arg)==arg
            assert allowed==(wanted==0)
        if not wanted:
            if op==1:
                assert ident not in self.spaces
                self.spaces[ident]=[]
            elif op==2:
                del self.spaces[ident]
                self.branch_rights={k:v for k,v in self.branch_rights.items() if k[0]!=ident}
            elif op in (3,10):
                assert va%arg==0 and all(va+arg<=old.va or old.va+old.size<=va for old in self.spaces[ident])
                pa=r[1] if aux==AUTO else aux
                assert pa%arg==0 and pa+arg<=1<<52
                if op==3:
                    assert self.case.base*PAGE<=pa and pa+arg<=(self.case.base+self.case.pages)*PAGE
                    for old in (v for group in self.spaces.values() for v in group if v.owned):
                        assert pa+arg<=old.pa or old.pa+old.size<=pa
                m=Mapping(va,pa,arg,flags,op==3)
                self.spaces[ident].append(m)
                payload=(pa,self.rights(ident,m),arg)
            elif op==4:
                assert m is not None
                payload=(m.pa+va-m.va,self.rights(ident,m),m.size)
            elif op==5:
                assert va==m.va
                m.flags=flags
            elif op==6:
                self.spaces[ident].remove(m)
                for branch in list(self.branch_rights):
                    owner,level,prefix=branch
                    if owner==ident and not any(LEVELS[v.size]<level and v.va>>SHIFT[level]==prefix for v in self.spaces[ident]):
                        del self.branch_rights[branch]
            elif op==7:
                self.branch_rights[ident,arg,va>>SHIFT[arg]]=flags
            elif op==11:
                assert m is not None and r[1]&1
                raw,own,page=r[1:4]
                if arg==LEVELS[m.size]:
                    assert (raw&0x000ffffffffff000)==m.pa
                    assert bool(raw&128)==(m.size!=PAGE)
                    assert bool(raw&(1<<63))==not_exec(m.flags)
                    assert bool(raw&2)==bool(m.flags&2) and bool(raw&4)==bool(m.flags&4)
                    assert bool(raw&8)==bool(m.flags&16) and bool(raw&16)==bool(m.flags&32)
                    assert bool(raw&256)==bool(m.flags&64)
                    assert (own,page)==(m.flags&15,m.size)
                else:
                    assert (own,page)==(self.branch_rights.get((ident,arg,va>>SHIFT[arg]),15),0)
                    assert not raw&128
                payload=(raw,own,page)
        assert r[1:4]==payload,(r[1:4],payload)
        assert r[4:]==self.stats(),(r[4:],self.stats())


def not_exec(flags):
    return not bool(flags&8)


def regular():
    c=Case("independent-spaces",0,8192,64)
    s=c.step
    s("empty",1,17)
    s("duplicate",1,17,status=2)
    s("second-root",1,81)
    s("allocate-four-levels",3,17,0,PAGE,15,AUTO)
    s("unaligned-offset-translate",4,17,183,6)
    s("dirty-and-accessed",11,17,0,1)
    s("second-leaf-shared-tables",3,17,PAGE,PAGE,1,4096*PAGE)
    s("readonly",4,17,PAGE,2,status=9)
    s("supervisor",4,17,PAGE,5,status=9)
    s("nx",4,17,PAGE,8,status=9)
    s("protect",5,17,PAGE,flags=15)
    s("changed-access",4,17,PAGE+27,12)
    s("limit-ancestor",7,17,0,4,1)
    s("inherited-denial",4,17,PAGE+15,2,status=9)
    s("ancestor-present",11,17,0,4)
    s("restore-ancestor",7,17,0,4,15)
    s("address-isolated",4,81,0,1,status=7)
    s("same-va-other-space",3,81,0,PAGE,3,AUTO)
    s("overlap",3,17,0,PAGE,1,AUTO,status=8)
    s("invalid-flags",3,17,2*PAGE,PAGE,2,AUTO,status=6)
    s("misaligned-va",3,17,1,PAGE,1,AUTO,status=4)
    s("misaligned-pa",3,17,2*PAGE,PAGE,1,129,status=4)
    s("noncanonical-low",3,17,1<<47,PAGE,1,AUTO,status=3)
    s("noncanonical-high",3,17,0xffff000000000000,PAGE,1,AUTO,status=3)
    s("range-overflow",3,17,AUTO-1,PAGE,1,AUTO,status=5)
    s("upper-canonical",3,17,0xffff800000000000,PAGE,1,AUTO)
    s("top-of-address-space",3,17,AUTO-PAGE+1,PAGE,1,AUTO)
    s("last-byte",4,17,AUTO,1)
    s("missing",4,17,5*PAGE,1,status=7)
    s("unmap",6,17,PAGE)
    s("double-unmap",6,17,PAGE,status=7)
    s("drop-last-table-leaf",6,17,0)
    s("check",8)
    s("drop-nonempty",2,17)
    s("other-space-alive",4,81,31,1)
    s("release-all",2,81)
    s("destroy-twice",2,81,status=1)
    return c


def large_pages():
    c=Case("huge-and-borrowed",0,8192,64)
    s=c.step
    high=1<<35
    s("first",1,1)
    s("second",1,2)
    s("two-megabyte",3,1,LARGE,LARGE,15,4*LARGE)
    s("large-offset",4,1,2*LARGE-1,1)
    s("small-under-large",3,1,LARGE+PAGE,PAGE,1,AUTO,status=8)
    s("borrow-one-gib",10,1,HUGE,HUGE,15|16|32|64,high)
    s("inspect-large-pte",11,1,HUGE,3)
    s("external-shared",10,2,HUGE,HUGE,1,high)
    s("external-offset",4,1,HUGE+1234567,6)
    s("borrow-managed-rejected",10,1,2*HUGE,PAGE,1,PAGE,status=8)
    s("map-small",3,1,3*HUGE,PAGE,1,AUTO)
    s("large-over-branch",10,1,3*HUGE,HUGE,1,2*high,status=8)
    s("final-physical-page",10,1,4*HUGE,PAGE,1,(1<<52)-PAGE)
    s("last-physical-byte",4,1,4*HUGE+PAGE-1,1)
    s("physical-address-overflow",10,1,5*HUGE,PAGE,1,1<<52,status=5)
    s("unmap-large",6,1,LARGE)
    s("free-one-tree",2,1)
    s("shared-frame-remains",4,2,HUGE+77,1)
    s("free-second-tree",2,2)
    return c


def exhaustion():
    cases=[]
    for name,pages,budget,expected in (("physical-exhaustion",1,64,10),("intermediate-table-failure",64,3,11)):
        c=Case(name,1000,pages,budget)
        c.step("root",1,1)
        c.step(name,3,1,0,PAGE,7,AUTO,status=expected)
        c.step("rollback-verified",8)
        c.step("stop",2,1)
        cases.append(c)
    partial=Case("rollback-partial-path",1000,7,64)
    partial.step("root",1,1)
    partial.step("existing-leaf",3,1,0,PAGE,7,AUTO)
    # Five pages are in use. A new PML4 branch can acquire a leaf and one
    # table before the second intermediate allocation fails.
    partial.step("rollback-partial-path",3,1,1<<39,PAGE,7,AUTO,status=11)
    partial.step("existing-leaf-after-rollback",4,1,97,5)
    partial.step("rollback-verified",8)
    partial.step("stop",2,1)
    cases.append(partial)
    return cases


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf",type=Path,default=ROOT/"build/core1/r12/vmm")
    args=parser.parse_args()
    results={}
    for case in [regular(),large_pages(),*exhaustion()]:
        data=case.packet()
        p=subprocess.run([args.elf],input=data,capture_output=True,timeout=60)
        assert p.returncode==0 and not p.stderr,(case.name,p.returncode,p.stderr)
        replies=list(REPLY.iter_unpack(p.stdout))
        ledger=FlatLedger(case)
        assert len(replies)==1+len(case.actions) and replies[0]==(0,0,0,0,*ledger.stats())
        outcomes={}
        for (tag,action,wanted),r in zip(case.actions,replies[1:]):
            try:
                ledger.observe(action,wanted,r)
                if tag=="dirty-and-accessed":
                    assert r[1]&96==96
            except (AssertionError,AttributeError,ValueError) as error:
                raise AssertionError((case.name,tag,action,r,str(error))) from error
            outcomes[tag]=r[0]
        assert not ledger.spaces and replies[-1][11]==case.pages
        results[case.name]={"pages":case.pages,"maxTables":case.budget,"replies":len(replies),
                            "statuses":outcomes,"final":replies[-1]}
    receipt={"status":"Accepted","elf":sha(args.elf),"test":sha(Path(__file__)),"cases":results}
    (ROOT/"evidence/core1/r12-vmm.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print("Accepted",len(results),"configurations,",sum(x["replies"] for x in results.values()),"checked replies")


if __name__=="__main__":
    main()
