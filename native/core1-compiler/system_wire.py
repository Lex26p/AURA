"""Query the R6-produced native policy for an explicit system effect."""
import subprocess

from wire import FRAME

EFFECTS = ("memory","ffi","syscall","mmio","dma","interrupt","driver","link")


class SystemPolicy:
    def __init__(self, image):
        self.image = image
        self.cache = {}

    def allows(self, effect, *, declared=True, interrupt=False):
        if effect not in EFFECTS:
            return False
        query = 1 + EFFECTS.index(effect) + 16*bool(declared) + 32*bool(interrupt)
        if query not in self.cache:
            words = [0]*4096
            words[0] = query
            proc = subprocess.run([self.image,"--system"],input=FRAME.pack(*words),capture_output=True,timeout=30)
            if proc.stderr or len(proc.stdout)!=FRAME.size or proc.returncode not in (0,1):
                raise RuntimeError("invalid system policy transport")
            reply = FRAME.unpack(proc.stdout)
            if reply[0]!=query or reply[10]!=1-proc.returncode:
                raise RuntimeError("inconsistent system policy outcome")
            self.cache[query] = bool(reply[10])
        return self.cache[query]
