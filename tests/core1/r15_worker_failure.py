"""Verify all-or-nothing admission of a native team, including a partially created team."""
import ctypes
import errno
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from allocation_contracts import ROOT, sha


def deny_thread_creation():
    class Insn(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("yes", ctypes.c_ubyte),
                    ("no", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class Filter(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.POINTER(Insn))]

    # Linux x86-64 clone / clone3. This filter applies only to the test child.
    instructions = (Insn*5)(Insn(0x20,0,0,0), Insn(0x15,1,0,56), Insn(0x15,0,1,435),
                             Insn(0x06,0,0,0x50000 | errno.EAGAIN), Insn(0x06,0,0,0x7fff0000))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38,1,0,0,0) or libc.prctl(22,2,ctypes.byref(Filter(5,instructions)),0,0):
        raise OSError(ctypes.get_errno(), "seccomp")


def main():
    image = ROOT / "build/core1/r15/atomics/publication"
    worker = Path(str(image)+".build") / "execution-workers.o"
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        # The public ELF explicitly returns the team errno through stdout and
        # prints the atomic counter; the coordinator still executes normally.
        denied = subprocess.run([image], preexec_fn=deny_thread_creation, capture_output=True, timeout=15)
        words = [w for w, in struct.iter_unpack("<Q", denied.stdout)]
        assert not denied.stderr and denied.returncode == 0 and words == [errno.EAGAIN, 0, 0], (denied, words)
        source = work / "failure.c"
        source.write_text(r"""
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
typedef void (*Step)(uint64_t *, const uint64_t **);
extern uint64_t aura_exec_run(uint64_t,Step);
extern int __real_pthread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
static unsigned starts;
static atomic_uint callbacks;
int __wrap_pthread_create(pthread_t *t,const pthread_attr_t *a,void *(*fn)(void *),void *arg) {
    if (++starts == 2) return EAGAIN;
    return __real_pthread_create(t,a,fn,arg);
}
static void task(uint64_t *result,const uint64_t **args) {
    (void)args;
    atomic_fetch_add(&callbacks,1);
    *result=0;
}
int main(void) {
    if (aura_exec_run(3,task)!=EAGAIN || starts!=2 || atomic_load(&callbacks)!=0) return 1;
    if (aura_exec_run(2,task)!=0 || starts!=4 || atomic_load(&callbacks)!=2) return 2;
    return 0;
}
""")
        probe = work / "failure"
        subprocess.run(["cc","-std=c11","-Wall","-Werror","-no-pie","-pthread",source,worker,
                        "-Wl,--wrap=pthread_create","-o",probe],check=True)
        tested = subprocess.run([probe],capture_output=True,timeout=15)
        assert tested.returncode == 0 and not tested.stdout and not tested.stderr
    record = {"status":"Accepted","test":sha(Path(__file__)),"workerObject":sha(worker),
              "publicELF":sha(image),"cloneDenied":words,"partialTeam":{"startsBeforeRefusal":1,
              "applicationCallbacks":0,"joinedBeforeReturn":True,"nextTeamCallbacks":2}}
    (ROOT/"evidence/core1/r15-worker-failure.json").write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
    print("Accepted Linux EAGAIN, rollback of one started pthread and subsequent two-worker execution")


if __name__=="__main__":
    main()
