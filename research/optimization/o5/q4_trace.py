"""Profile the qualified applications; run with Linux Python from any directory."""
from collections import Counter, defaultdict, deque, namedtuple
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from q4_build import ROOT, build, sha

sys.path.insert(0,str(ROOT/"tests/core1"))
from r15_scheduler import fixture, portions

E = namedtuple("E","lane tag wall cpu a b")
STOP = 1 << 63


def summary(xs):
    s = sorted(xs)
    if not s:
        return {"n":0}
    return dict(n=len(s), p50=s[math.ceil(.5*len(s))-1], p95=s[math.ceil(.95*len(s))-1],
                max=s[-1],total=sum(s))


def scoped(events,tag):
    return [e for e in events if e.tag==tag]


def pairs(events,begin,end):
    pending = {}
    for e in events:
        if e.tag==begin:
            pending[e.lane]=e
        elif e.tag==end:
            yield pending.pop(e.lane),e


def lengths(events,begin,end):
    return summary(b.wall-a.wall for a,b in pairs(events,begin,end))


def lock_times(events):
    # Each cond_wait releases and re-acquires the mutex. Its parked interval
    # belongs to neither lock hold. Reacquisition delay is inside cond_wait.
    out = {}
    for name in ("channel","guard","ticket","region","epoch","gate"):
        spans=scoped(events,name+"Lock")
        parked=sum(e.tag=="park" and e.a=={"epoch":4,"gate":5}.get(name,-1) for e in events)
        assert sum(e.a==(1<<64)-1 for e in spans)==parked
        out[name]={"acquireCalls":len(spans)-parked,"condReacquisitions":parked,
                   "waitNs":summary(e.a for e in spans if e.a!=(1<<64)-1),"holdNs":summary(e.b for e in spans)}
    return out


def waits(events,jobs):
    outcomes=Counter()
    waiting={}
    parked=Counter()
    returns=Counter()
    woken=set()
    for e in events:
        if e.tag=="wait":
            assert e.lane not in waiting
            waiting[e.lane]=False
        if e.tag=="return":
            returns[e.a]+=1
            if e.a==4:
                waiting[e.lane]=True
                woken.add(e.lane)
        if e.tag=="park":
            parked[e.a]+=1
        if e.tag=="take" and e.lane in waiting:
            source="blocked" if waiting.pop(e.lane) else "epochAlreadyChanged"
            outcome="empty" if not e.a else "terminal" if e.a==STOP else "job"
            outcomes[source+"."+outcome]+=1
    assert not waiting and parked==returns
    notify=len(scoped(events,"notify"))
    waits=scoped(events,"wait")
    blocked=sum(e.a==e.b for e in waits)
    return {"epochs":len(scoped(events,"epoch")),"notify":notify,"notifyPerJob":notify/jobs,
            "waitCalls":len(waits),"waitsActuallyBlocked":blocked,"condReturns":returns[4],
            "distinctThreadLanesAwakened":len(woken),
            "sameGenerationReparks":returns[4]-blocked,"gateCondReturns":returns[5],
            "afterGroupWait":dict(outcomes),"groupWaitNs":lengths(events,"wait","waitEnd")}


def teams(events):
    rows=[]
    for a,b in pairs(events,"run","runEnd"):
        part=[e for e in events if a.wall<=e.wall<=b.wall]
        callbacks=scoped(part,"callback")
        last_task=[e for e in part if e.tag=="phase" and e.b==2 or e.tag=="publishEnd" and e.b==0]
        gate,=scoped(part,"gateOpen")
        clean,=scoped(part,"clean")
        row={"group":"application" if a.b else "raceControl","workers":a.a,"runNs":b.wall-a.wall,
             "allocationNs":scoped(part,"allocated")[0].wall-a.wall,"pthreadCreateNs":lengths(part,"create","created"),
             "toGateOpenNs":gate.wall-a.wall,"gateOpenToCallbackNs":summary(e.wall-gate.wall for e in callbacks),
             "callbackNs":lengths(part,"callback","callbackEnd"),"joinNs":lengths(part,"join","joined"),
             "lastCallbackToJoinEndNs":scoped(part,"joined")[-1].wall-scoped(part,"callbackEnd")[-1].wall,
             "cleanupNs":b.wall-clean.wall}
        if last_task:
            row["lastTaskEndToJoinEndNs"]=scoped(part,"joined")[-1].wall-last_task[-1].wall
        rows.append(row)
    return rows


def work_phases(events):
    started={e.a:e for e in events if e.tag=="phase" and e.b==1}
    done={e.a:e for e in events if e.tag=="phase" and e.b==2}
    assert started.keys()==done.keys()
    assert all(e.lane==done[i].lane for i,e in started.items())
    return {"jobs":len(started),"wallNs":summary(done[i].wall-e.wall for i,e in started.items()),
            "threadCpuNs":summary(done[i].cpu-e.cpu for i,e in started.items())}


def q4(events):
    sends=scoped(events,"channelReady")
    takes=scoped(events,"channelTaken")
    begin={e.a:e for e in events if e.tag=="phase" and e.b==1}
    end={e.a:e for e in events if e.tag=="phase" and e.b==2}
    assert [e.a for e in sends]==[e.a for e in takes]==list(range(8))
    assert set(begin)==set(end)==set(range(8))
    assert [e.b for e in sends]==list(range(1,9)) and [e.b for e in takes]==list(range(7,-1,-1))
    mul=scoped(events,"mulTSC")
    assert len(mul)==8
    run,=scoped(events,"run")
    joined,=scoped(events,"runEnd")
    after=[e for e in events if e.wall>joined.wall]
    before=[e for e in events if e.wall<run.wall]
    active=[e for e in events if run.wall<=e.wall<=joined.wall]
    synthetic_events=scoped(after,"state")
    synthetic=[e.b for e in synthetic_events]
    assert synthetic==[1,2,3,6,7],synthetic
    assert not any(e.tag in {"enqueue","take","state"} for e in active)
    return {"fifoVerified":True,"started":8,"completed":8,"completedWithoutSuspension":8,
            "zeroResidenceTasks":sum(a.wall==b.wall for a,b in zip(sends,takes)),
            "emptyToNonempty":sum(e.b==1 for e in sends),"postJoinCancellationStates":synthetic,
            "postJoinOnlyRunningToSuspendedNs":synthetic_events[2].wall-synthetic_events[1].wall,
            "postJoinOnlySuspendedToRequeueNs":scoped(after,"enqueue")[1].wall-synthetic_events[2].wall,
            "readyToTakeNs":summary(b.wall-a.wall for a,b in zip(sends,takes)),
            "readyToRunningNs":summary(begin[e.a].wall-e.wall for e in sends),
            "publicationAndStartBySlotNs":[[e.a,e.wall-sends[0].wall,begin[e.a].wall-sends[0].wall] for e in sends],
            "registrationSendNs":lengths(before,"channel_sendBegin","channelReady"),
            "extractionNs":lengths(active,"channel_receiveBegin","channelTaken"),
            "receivedToServiceNs":summary(begin[e.a].wall-e.wall for e in takes),
            "runningToSuspendedNs":summary([]),"suspendedToReadyNs":summary([]),
            "serviceIncludingPublishAndRelease":work_phases(active),
            "payloadMultiplyTscTicks":summary(e.a for e in mul),"emptyTscBracketTicks":summary(e.b for e in mul),
            "releaseOwnerNs":lengths(active,"resource_releaseBegin","resource_releaseEnd"),
            "waits":waits(active,8),"teams":teams(events),"wholeProcessLocks":lock_times(events),
            "workerTeamLocks":lock_times(active)}


def registry(events,n):
    # Exclude raceGroup (which uses a separate registry) and retain the
    # coordinator's continuation enqueues between the two application teams.
    cut=next(e.wall for e in events if e.tag=="regBegin" and e.a==n+1)
    rows=[e for e in events if e.wall>=cut]
    fifo=deque()
    previous={}
    suspended={}
    taken={}
    ready={}
    state_read={}
    repeat_reads=0
    completed=set()
    ever_suspended=set()
    latencies=defaultdict(list)
    empty_to_ready=max_depth=0
    pushed=[]
    popped=[]
    for e in rows:
        if e.tag=="enqueue":
            empty_to_ready+=not fifo
            fifo.append(e)
            pushed.append(e.a)
            ready[e.a]=e.wall
            max_depth=max(max_depth,len(fifo))
            if e.a in suspended:
                latencies["suspendedToEnqueue"].append(e.wall-suspended.pop(e.a))
        elif e.tag=="take" and 0<e.a<STOP:
            front=fifo.popleft()
            assert front.a==e.a,(front,e)
            popped.append(e.a)
            taken[e.a]=e.wall
            latencies["readyToRunning"].append(e.wall-front.wall)
        elif e.tag=="state":
            state_read.pop(e.a,None)
            if e.b==3:
                suspended[e.a]=e.wall
                ever_suspended.add(e.a)
                latencies["runningToSuspended"].append(e.wall-taken[e.a])
            elif e.b in (4,5,7):
                assert e.a not in completed and e.a in taken
                completed.add(e.a)
                latencies[{4:"runningToDone",5:"runningToFailed",7:"runningToCancelled"}[e.b]].append(e.wall-taken[e.a])
            previous[e.a]=e.b
        elif e.tag=="stateRead":
            repeat_reads+=state_read.get(e.a)==e.b
            state_read[e.a]=e.b
        elif e.tag=="phase" and e.b==1:
            latencies["enqueueToFirstUsefulPhase"].append(e.wall-ready[e.a])
    assert pushed==popped and not fifo and not suspended and completed==set(range(1,n+1))
    return {"fifoVerified":True,"fifoOrdinalsSha256":hashlib.sha256(bytes(pushed)).hexdigest(),
            "enqueues":len(pushed),"dispatches":len(popped),"maxFifoDepth":max_depth,
            "emptyToNonempty":empty_to_ready,"completed":len(completed),
            "completedWithoutSuspension":n-len(ever_suspended),"terminalStates":dict(Counter(previous.values())),
            "zeroResidenceDispatches":latencies["readyToRunning"].count(0),
            "stateReads":len(scoped(rows,"stateRead")),"sameValueReadsSinceLastStateWrite":repeat_reads,
            "stateWrites":len(scoped(rows,"state")),"verifiedResourceOwnersReleased":2*len(range(9,n+1,4))+1,
            "stateIntervalNs":{key:summary(v) for key,v in latencies.items()},
            "registerTaskNs":lengths(rows,"regBegin","regEnd"),"takeReadyNs":lengths(rows,"takeBegin","take"),
            "taskIndexNs":lengths(rows,"indexBegin","indexEnd"),"publishTaskNs":lengths(rows,"publishBegin","publishEnd"),
            "cancelTaskNs":lengths(rows,"cancelBegin","cancelEnd"),"applicationLocks":lock_times(rows),
            "waits":waits(rows,n),"workInterval":work_phases(rows),"teams":teams(events)}


def verify(kind,output,workers,pages,obj):
    nums=[v for v, in struct.iter_unpack("<Q",output)]
    if kind=="q4":
        assert nums==[1,9,0,*[i*i for i in range(1,9)],3,7,0,9,0,0]
        return
    n=31
    pending=len(range(9,n+1,4))
    assert nums[:8]==[n,n,pending,pending,n,0,0,2*pending+1]
    assert nums[8] in ((0,) if workers==1 else (4,7))
    rows=[nums[i:i+7] for i in range(9,len(nums),7)]
    assert [r[0] for r in rows]==list(range(1,n+1))
    assert [r[1] for r in rows[:6]]==[4,4,7,4,7,5] and rows[5][2]==11
    assert len({r[6] for r in rows[8::4] if r[6]})==pending
    for t,s,v,k,_,_,_ in rows[6:]:
        if t%4==1:
            assert k==2 and v==2*t and s==(7 if t%8==1 else 4)
        elif t%4==2:
            expected=t
            for _ in range(61):
                expected=(17*expected+13)%65521
            # Task 10 may cancel after calculating its value but before committing.
            assert (s,v)==(4,expected) or (t==10 and s==7 and v in (0,expected)),(t,s,v)
        else:
            assert s==4
    assert [r[2] for r in rows[6::4]]==[sum(bool(v&1)+4096*(v&3==3) for v in part)
        for part in portions(pages,len(rows[6::4]))]
    sections=[struct.unpack_from("<IIQQQQIIQQ",obj,i) for i in range(struct.unpack_from("<Q",obj,40)[0],len(obj),64)]
    assert [r[2] for r in rows[7::4]]==[sum(r[5] for r in part if r[2]&2) for part in portions(sections,len(rows[7::4]))]


def observe(work,kind,workers,cpus,pages,obj):
    words=[workers,*range(1,9)] if kind=="q4" else [31,workers,len(pages),len(obj),100000,*pages,*obj]
    data=struct.pack(f"<{len(words)}Q",*words)
    path=work/"trace"
    env={k:v for k,v in os.environ.items() if k not in ("AURA_WORKER_TRACE_FD","AURA_O5_EVENTS")}
    def run(mode,save=False):
        start=perf_counter_ns()
        p=subprocess.run([work/mode],input=data,capture_output=True,timeout=30,
                         env=env|({"AURA_O5_EVENTS":str(path)} if save else {}))
        elapsed=perf_counter_ns()-start
        assert p.returncode==0 and not p.stderr,(kind,workers,p.returncode,p.stderr)
        verify(kind,p.stdout,workers,pages,obj)
        return elapsed
    previous=os.sched_getaffinity(0)
    try:
        os.sched_setaffinity(0,cpus)
        run("plain")
        run("diagnostic")
        timings=[]
        for i in range(5):
            order=("plain","diagnostic") if not i%2 else ("diagnostic","plain")
            timings.append({mode:run(mode) for mode in order})
        export=run("diagnostic",True)
    finally:
        os.sched_setaffinity(0,previous)
    events=[]
    for line in path.read_text().splitlines():
        lane,tag,*numbers=line.split()
        events.append(E(int(lane),tag,*map(int,numbers)))
    events.sort(key=lambda e:e.wall)
    report=q4(events) if kind=="q4" else registry(events,31)
    return {"workers":workers,"inputSHA256":hashlib.sha256(data).hexdigest(),"cpuAffinity":cpus,
            "observerPairsWallNs":timings,"diagnosticWithTraceExportWallNs":export,
            "observerDeltaWallNs":summary(p["diagnostic"]-p["plain"] for p in timings),
            "diagnostic":report}


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base",type=Path,default=ROOT/"build/core1/o5/base")
    cli.add_argument("--out",type=Path,default=ROOT/"evidence/optimization/o5-q4-trace.json")
    args=cli.parse_args()
    physical={}
    for cpu in sorted(os.sched_getaffinity(0)):
        topology=Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        key=tuple((topology/f).read_text().strip() for f in ("physical_package_id","core_id"))
        physical.setdefault(key,cpu)
    cpus=list(physical.values())[:6]
    assert len(cpus)>=4
    result={"format":"AURA.O5.Q4SchedulerDiagnostics/1","base":"0364d1cc160c3415df827ab0d169978e5ae27334",
            "quantiles":"empirical nearest rank; all durations ns except explicitly named TSC ticks",
            "instrumentation":"paired CLOCK_MONOTONIC, thread CPU for phases, per-thread lane buffers; five alternating warmed end-to-end pairs exclude ASCII export; separate full export run supplies distributions",
            "sources":{p.name:sha(p) for p in Path(__file__).parent.glob("q4_*") if p.is_file()},
            "inputs":{"q4Values":list(range(1,9)),"r15Tasks":31,"r15WorkCpuBudgetNs":100000}}
    with TemporaryDirectory(prefix="aura-o5-clients-") as tmp:
        root=Path(tmp)
        obj=fixture(root)
        pages=[(i*11371)^(i//3) for i in range(31*3+17)]
        for kind in ("q4","r15"):
            work=root/kind
            work.mkdir()
            product=build(work,args.base.resolve(),kind)
            result[kind]=product|{"runs":[]}
            for w in (1,2,4,6):
                if w<=len(cpus):
                    result[kind]["runs"].append(observe(work,kind,w,cpus,pages,obj))
                    print(kind,w,"verified",flush=True)
    args.out.write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    main()
