"""Qualify affine channel messages, receiver cleanup and lexical lock ownership on Linux."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, load, sha


PROJECT=ROOT/"examples/execution-ownership/project.cj1"
MODULE=PROJECT.parent/"exchange.cj1"
OUTPUT=ROOT/"build/core1/r15/ownership/program"
NORMAL=[0,0,1,90,0,2,90,90,5,0,1,1,2,3,14,14,0,1,0,0,0,3]


def cli(*args):
    run=subprocess.run(["sh",ROOT/"aura",*args],capture_output=True,timeout=240)
    assert not run.stderr,run.stderr
    return run.returncode,json.loads(run.stdout)


def diagnostics(tmp):
    def functions(module):
        return {f["id"]:f for f in module["functions"]}
    def guard(module,body):
        functions(module)["guardEarly"]["body"][0][3]=body
    q="exchange.packets"
    m="exchange.total"
    cases={
        "thread-affine-mapping":("NotSend",lambda x:x["channels"].append({"id":"invalid","value":"Mapping"})),
        "nested-nonsend":("NotSend",lambda x:x["types"][0]["variants"].append(["Affine","FileOwner"])),
        "post-send-owner":("UseAfterMove",lambda x:functions(x)["producer"]["body"][1][4].insert(0,["do","slot.label"])),
        "send-with-loan":("ActiveRegionLoan",lambda x:functions(x)["producer"]["body"].__setitem__(1,
             ["with.loan","labelView",["loan","Ref<U64>","slot.label",0,1],
              [["channel.send",q,"slot","status",[["return",0]],[["return",1]]]]])),
        "no-shared-write":("SharedWrite",lambda x:functions(x)["readTotal"]["body"][0][3].insert(0,["set","n",15])),
        "no-shared-owner":("NotSync",lambda x:(x["mutexes"].append({"id":"more","value":"Packet"}),
                          functions(x)["readTotal"]["body"][0].__setitem__(1,"exchange.more"))),
        "no-lock-release-token":("MissingGuard",lambda x:guard(x,[["do",["mutex.release",m]],["return",0]])),
        "nested-lock":("NestedLock",lambda x:guard(x,[["with.lock",m,"other",[["return",0]]]])),
        "wait-with-guard":("WaitWithGuard",lambda x:guard(x,[["do",["group.wait",0]],["return",0]])),
        "hidden-wait":("WaitWithGuard",lambda x:(x["functions"].append({"id":"waiting","params":[],"locals":[],
                         "result":"U64","body":[["do",["group.wait",0]],["return",0]]}),guard(x,[["return",["call","waiting"]]]))),
        "guard-reference":("GuardLoanEscape",lambda x:guard(x,[["with.loan","leak",["loan","Ref<U64>","n",0,1],
                         [["return",["load.ref","leak",0]]]],["return",0]])),
    }
    observed={}
    base=load(PROJECT)
    for label,(expected,mutate) in cases.items():
        module=deepcopy(load(MODULE))
        mutate(module)
        path=tmp/(label+".cj1")
        path.write_text(json.dumps({**base,"modules":[module]}))
        status,result=cli("inspect",path)
        assert status and result["diagnostics"][0]["code"]==expected,(label,result)
        observed[label]=expected
    return observed


def provider_probe(tmp):
    # Independent callers exercise statuses inaccessible via an admitted lexical guard.
    source=tmp/"probe.c"
    source.write_text(r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <dirent.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdatomic.h>
typedef struct Guard Guard;
typedef _Atomic(Guard *) Slot;
extern uint64_t aura_exec_guard_begin(Slot *,int);
extern uint64_t aura_exec_guard_end(Slot *);
extern void aura_exec_guard_destroy(Slot *);
extern void aura_exec_owner_start(void);
extern void *aura_exec_resource_acquire(uint64_t,int);
extern void *aura_exec_resource_collect(uint64_t);
extern uint64_t aura_exec_resource_ticket(void *);
extern uint64_t aura_exec_resource_park(void *);
extern uint64_t aura_exec_resource_release(void *,int);
typedef struct Channel Channel;
typedef _Atomic(Channel *) Port;
extern uint64_t aura_exec_channel_open(Port *,size_t,size_t);
extern uint64_t aura_exec_channel_send(Port *,void *,int);
extern uint64_t aura_exec_channel_receive(Port *,void *);
extern uint64_t aura_exec_channel_close(Port *,int);
extern void aura_exec_channel_destroy(Port *);
static int eventfds(void) {
    DIR *dir=opendir("/proc/self/fd");
    assert(dir);
    struct dirent *e;
    int count=0;
    while ((e=readdir(dir))) {
        char target[128];
        ssize_t n=readlinkat(dirfd(dir),e->d_name,target,sizeof target);
        const char expected[]="anon_inode:[eventfd]";
        if (n==(ssize_t)sizeof(expected)-1 && !memcmp(target,expected,n)) count++;
    }
    closedir(dir);
    return count;
}
static Slot slot;
static uint64_t generation;
static pthread_barrier_t overlap;
static void *wrong(void *unused) {
    (void)unused;
    assert(aura_exec_guard_end(&slot)==6);
    assert(aura_exec_guard_begin(&slot,1)==5);
    assert(aura_exec_resource_collect(generation)==NULL);
    return NULL;
}
static void *reader(void *unused) {
    (void)unused;
    assert(aura_exec_guard_begin(&slot,2)==0);
    pthread_barrier_wait(&overlap);
    pthread_barrier_wait(&overlap);
    assert(aura_exec_guard_end(&slot)==0);
    return NULL;
}
int main(void) {
    pthread_t peer;
    aura_exec_owner_start();
    Port fifo=NULL;
    uint64_t a=51,b=83,c=97,value=0;
    assert(aura_exec_channel_open(&fifo,2,8)==0);
    assert(aura_exec_channel_receive(&fifo,&value)==3);
    assert(aura_exec_channel_send(&fifo,&a,1)==0 && !a);
    assert(aura_exec_channel_send(&fifo,&b,1)==0 && !b);
    assert(aura_exec_channel_send(&fifo,&c,1)==1 && c==97);
    assert(aura_exec_channel_close(&fifo,0)==0);
    assert(aura_exec_channel_send(&fifo,&c,1)==2 && c==97);
    assert(aura_exec_channel_receive(&fifo,&value)==0 && value==51);
    assert(aura_exec_channel_receive(&fifo,&value)==0 && value==83);
    assert(aura_exec_channel_receive(&fifo,&value)==2 && value==83);
    assert(aura_exec_channel_close(&fifo,1)==0);
    aura_exec_channel_destroy(&fifo);
    int baseline=eventfds();
    void *ticket=aura_exec_resource_acquire(99,0);
    assert(eventfds()==baseline+1);
    generation=aura_exec_resource_ticket(&ticket);
    assert(ticket && generation && aura_exec_resource_park(&ticket)==0 && !ticket);
    assert(aura_exec_guard_begin(&slot,0)==0);
    assert(aura_exec_guard_begin(&slot,0)==6);
    assert(!pthread_create(&peer,NULL,wrong,NULL) && !pthread_join(peer,NULL));
    assert(aura_exec_guard_end(&slot)==0 && aura_exec_guard_end(&slot)==6);
    assert(!pthread_barrier_init(&overlap,NULL,2));
    assert(aura_exec_guard_begin(&slot,2)==0);
    assert(!pthread_create(&peer,NULL,reader,NULL));
    pthread_barrier_wait(&overlap);
    pthread_barrier_wait(&overlap);
    assert(aura_exec_guard_end(&slot)==0 && !pthread_join(peer,NULL));
    pthread_barrier_destroy(&overlap);
    ticket=aura_exec_resource_collect(generation);
    assert(ticket && aura_exec_resource_release(&ticket,2)==0 && !ticket);
    assert(aura_exec_resource_release(&ticket,2)==6 && eventfds()==baseline);
    ticket=aura_exec_resource_acquire(99,0);
    uint64_t next=aura_exec_resource_ticket(&ticket);
    assert(next!=generation && aura_exec_resource_park(&ticket)==0);
    assert(aura_exec_resource_collect(generation)==NULL);
    ticket=aura_exec_resource_collect(next);
    assert(ticket && aura_exec_resource_release(&ticket,2)==0 && eventfds()==baseline);
    aura_exec_guard_destroy(&slot);
    puts("accepted");
}
""")
    obj=Path(str(OUTPUT)+".build")/"execution-ownership.o"
    probe=tmp/"probe"
    subprocess.run(["cc","-std=c11","-O2","-Wall","-Werror","-pthread","-no-pie",source,obj,"-o",probe],check=True)
    p=subprocess.run([probe],capture_output=True,timeout=10)
    assert p.returncode==0 and p.stdout==b"accepted\n" and not p.stderr,p
    return {"providerObject":sha(obj),"foreignUnlock":6,"doubleUnlock":6,"recursiveLock":6,
            "tryLockContention":5,"concurrentReaders":2,"fifo":[51,83],"liveLinuxEventfdDelta":[1,0],"foreignCollect":"denied","staleGeneration":"denied","secondRelease":6}


def main():
    OUTPUT.parent.mkdir(parents=True,exist_ok=True)
    status,built=cli("build",PROJECT,"--output",OUTPUT)
    assert status==0 and built["published"],built
    expected={0:(0,NORMAL),1:(79,NORMAL[:17])}
    runs={}
    for mode,(exit_code,words) in expected.items():
        p=subprocess.run([OUTPUT],input=struct.pack("<Q",mode),capture_output=True,timeout=15)
        got=[x for x, in struct.iter_unpack("<Q",p.stdout)]
        assert p.returncode==exit_code and got==words and not p.stderr,(mode,p.returncode,got,p.stderr)
        runs[mode]={"exit":p.returncode,"words":got}
    with TemporaryDirectory() as folder:
        tmp=Path(folder)
        refusals=diagnostics(tmp)
        boundary=provider_probe(tmp)
    result={"status":"Accepted","test":sha(Path(__file__)),"elf":sha(OUTPUT),"buildID":built["buildID"],
            "runs":runs,"provider":boundary,"rejections":refusals}
    (ROOT/"evidence/core1/r15-ownership.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("Accepted native cross-thread ownership, scoped guards and",len(refusals),"admission refusals")


if __name__=="__main__":
    main()
