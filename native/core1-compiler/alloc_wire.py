"""Ownership obligations sent to the independently compiled R5 native unit."""
import subprocess

from frontend import Diagnostic
from wire import FRAME

STAGE = ("allocation","frontend")
OWNERS = {"live":0,"freed":1,"moved":2,"read":3,"mut":4}
ACTIONS = {"free":1,"move":2,"reserve":3,"change-length":4,"write":5,"observe":6,
           "share":7,"exclusive":8}
ERRORS = {
    1:("DoubleFree","the owner has already released this buffer"),
    2:("UseAfterFree","the buffer was released"),
    3:("UseAfterMove","this name transferred ownership"),
    4:("WrongProvider","the requested release provider differs from the allocator"),
    5:("BorrowConflict","a structural change conflicts with a live loan"),
    6:("ImmutableWrite","a read-only Buf parameter cannot change the resource"),
    7:("NotOwner","the synchronous parameter does not own this allocation"),
    8:("ClosedProvider","the provider was already closed"),
    9:("LiveResources","the provider has live child owners"),
    10:("InvalidAllocationOperation","unknown native ownership obligation")
}


def reject(code,detail,reason):
    raise Diagnostic(code,{**detail,"reason":reason},*STAGE)


class Ownership:
    def __init__(self,image):
        self.image = image

    def decide(self,args,detail):
        words = [0]*4096
        words[:len(args)] = args
        proc = subprocess.run([self.image,"--allocation"],input=FRAME.pack(*words),
                              capture_output=True,timeout=30)
        if proc.stderr or len(proc.stdout)!=FRAME.size:
            raise RuntimeError("invalid native allocation response")
        result = FRAME.unpack(proc.stdout)
        if result[:8]!=tuple(words[:8]):
            raise RuntimeError("native allocation request identity mismatch")
        if proc.returncode==0 and (result[8],result[10])==(0,1):
            return
        if proc.returncode==1 and not result[10] and result[8] in ERRORS:
            code,reason = ERRORS[result[8]]
            reject(code,detail,reason)
        raise RuntimeError("invalid native allocation verdict")

    def owner(self,action,state,loans,same_provider,detail):
        self.decide([1,ACTIONS[action],OWNERS[state],loans,int(same_provider)],detail)

    def provider(self,closing,closed,loans,children,detail):
        self.decide([2,int(closing),int(closed),loans,children],detail)
