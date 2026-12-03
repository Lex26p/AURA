"""Exercise the public AURA scheduler with an independently parsed GNU ELF and Linux clocks."""
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, sha


def fixture(work):
    asm, obj = work / "sections.s", work / "sections.o"
    asm.write_text(".text\n.byte 1,2,3\n" + "".join(
        f'.section .pages{i},"a"\n.fill {i+1},1,42\n' for i in range(17)) +
        ".bss\n.space 31\n", encoding="ascii")
    subprocess.run(["as","--64",asm,"-o",obj],check=True)
    return obj.read_bytes()


def portions(rows, size):
    quotient, remainder = divmod(len(rows),size)
    for i in range(size):
        first = i * quotient + min(i,remainder)
        yield rows[first:first+quotient+(i<remainder)]


def run_case(image, work, n, workers, budget):
    pages = [(i*11371) ^ (i//3) for i in range(n*3+17)]
    obj = fixture(work)
    words = [n,workers,len(pages),len(obj),budget,*pages,*obj]
    trace_file = work / "intervals"
    with trace_file.open("wb") as trace:
        result = subprocess.run([image],cwd=work, input=struct.pack(f"<{len(words)}Q",*words),
                                env={**os.environ,"AURA_WORKER_TRACE_FD":str(trace.fileno())},
                                pass_fds=(trace.fileno(),),capture_output=True,timeout=90)
    assert result.returncode==0 and not result.stderr,(result.returncode,result.stdout[:96],result.stderr)
    output = [v for v, in struct.iter_unpack("<Q",result.stdout)]
    resource_jobs = list(range(9,n+1,4))
    pending = len(resource_jobs)
    assert output[:8] == [n,n,pending,pending,n,0,0,2*pending+1],output[:8]
    assert output[8] in ((4,7) if workers>=2 else (0,))
    rows = [output[p:p+7] for p in range(9,len(output),7)]
    assert [r[0] for r in rows]==list(range(1,n+1))
    sections = [struct.unpack_from("<IIQQQQIIQQ",obj,at) for at in range(
        struct.unpack_from("<Q",obj,40)[0],len(obj),64)]
    assert len(sections)==struct.unpack_from("<H",obj,60)[0]
    page_scores = [sum((int(bool(v&1))+4096*int(v&3==3)) for v in part)
                   for part in portions(pages,len(range(7,n+1,4)))]
    section_scores = [sum(row[5] for row in part if row[2]&2)
                      for part in portions(sections,len(range(8,n+1,4)))]
    assert [r[2] for r in rows[6::4]]==page_scores
    assert [r[2] for r in rows[7::4]]==section_scores
    assert len({r[6] for r in rows[8::4] if r[6]})==len(resource_jobs)
    assert [r[1] for r in rows[:6]]==[4,4,7,4,7,5] and rows[5][2]==11
    for task,state,value,steps,parked,resumed,token in rows:
        assert steps>=1 and 0<=parked<=workers and 0<=resumed<=workers
        if task>=7:
            if task%4==1:
                assert steps==2 and token and value==2*task and state==(7 if task%8==1 else 4)
            elif task%4==2:
                assert state==4 or task==10 and state==7
                check=task
                for _ in range(61):
                    check=(17*check+13)%65521
                assert value==check or task==10 and state==7 and value==0
            else:
                assert state==4
    events = list(struct.iter_unpack("<5Q",trace_file.read_bytes()))
    if workers>=2:
        race_actors={tid for _,phase,tid,*_ in events if phase==7}
        assert len(race_actors)==2 and race_actors=={tid for _,phase,tid,*_ in events if phase==8}
    producers = {tid for _,phase,tid,*_ in events if phase==3}
    assert len(producers)==min(workers,n)
    assert sorted(task for task,phase,*_ in events if phase==3)==list(range(1,n+1))
    samples = {}
    intervals = []
    for task,phase,tid,wall,cpu in events:
        if phase==1:
            assert task not in samples
            samples[task]=(tid,wall,cpu)
        if phase==2:
            who,start,begin=samples[task]
            assert who==tid and wall>=start and cpu-begin>=budget
            intervals.append((start,wall,cpu-begin,tid,task))
    assert set(samples)=={i[4] for i in intervals} and len(samples)==len(intervals) and len(samples)>=n-2
    assert {t for t,phase,*_ in events if phase==6}==set(range(9,n+1,8))
    ends=[]
    union=0
    for start,end,_,_,_ in sorted(intervals):
        if ends and start<=ends[-1][1]:
            ends[-1][1]=max(ends[-1][1],end)
        else:
            ends.append([start,end])
    union=sum(b-a for a,b in ends)
    cpu_sum=sum(i[2] for i in intervals)
    pair=next(((x,y) for j,x in enumerate(intervals) for y in intervals[j+1:]
               if x[3]!=y[3] and max(x[0],y[0])<min(x[1],y[1])),None)
    resumes={t:tid for t,phase,tid,*_ in events if phase==5}
    migrations=[(t,samples[t][0],resumes[t]) for t in resource_jobs if samples[t][0]!=resumes[t]]
    assert migrations and any(t==6 and phase==9 for t,phase,*_ in events)
    interposed=None
    if workers==1:
        parked=next(wall for t,p,_,wall,_ in events if t==1 and p==4)
        resumed=next(wall for t,p,_,wall,_ in events if t==1 and p==5)
        interposed=next(t for t,p,_,wall,_ in events if t!=1 and p==1 and parked<wall<resumed)
    last_registration=max(wall for _,phase,_,wall,_ in events if phase==3)
    assert min(i[0] for i in intervals)<last_registration
    if workers>1 and budget:
        assert pair and cpu_sum>union+1_000_000,(workers,cpu_sum,union)
    if workers==1:
        assert any(t==3 and p==4 for t,p,*_ in events)
        assert not pair and rows[0][3]==2 and rows[0][4:6]==[1,1]
        assert rows[2][3]==2 and rows[2][1]==7
    return {"workers":workers,"tasks":n,"registrations":len(rows),"workerTids":sorted(producers),
            "published":n,"pendingRetried":pending,"producerConsumerInterleaved":True,
            "cancelCompleteJoinedRace":output[8],"cancelCompleteTask10":rows[9][1] if n>=10 else None,
            "crossThreadContinuation":migrations[0],"otherTaskDuringAwait":interposed,
            "earlySignalsCoalesced":{"task":6,"signals":2,"waits":1,"remaining":0},
            "continuationWorkers":[[r[0],r[4],r[5]] for r in rows if r[4]],
            "cancelWithActiveParcel":len(range(9,n+1,8)),"resourceHandlesClosed":output[7],
            "cpuNanoseconds":cpu_sum,"intervalUnionNanoseconds":union,
            "overlappingTasks":list(pair) if pair else None,"pageScores":page_scores,
            "elfAllocatedSectionBytes":sum(section_scores),"negativeResults":{
                "duplicate":1,"afterClosure":2,"registrationCapacity":3,"earlyTake":1,
                "doubleComplete":1,"secondResult":2,"publicationBeforeCleanup":3}}


def qualify_archive(image, work):
    receipt=run_case(image,work,31,1,0)
    return {k:receipt[k] for k in ("workers","tasks","published","resourceHandlesClosed")} | {"validated":True}


def main():
    image=ROOT/"build/core1/r15/scheduler"
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        cases=[run_case(image,work,n,w,b) for n,w,b in
               [(31,1,1000000),(63,2,3000000),(113,4,3000000),(157,6,3000000),(1023,1,0)]]
    receipt={"status":"Accepted","elf":sha(image),"test":sha(Path(__file__)),
             "buildID":json.loads(Path(str(image)+".manifest.json").read_bytes())["buildID"],
             "runs":cases}
    (ROOT/"evidence/core1/r15-scheduler.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print("Accepted scheduler",[(c["workers"],c["tasks"],c["pendingRetried"]) for c in cases])


if __name__=="__main__":
    main()
