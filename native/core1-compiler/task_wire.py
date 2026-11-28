"""Query the R5-produced native capture witness table, with a closed compiler ABI."""
import subprocess

from wire import FRAME

KINDS = ("U8","U32","sum","heapBuf","poolBuf","arenaBuf","slice","mutex","channel","other")
MODES = ("value","move","share","mutex","channel")


class TaskPolicy:
    def __init__(self, image):
        self.image = image
        self.cache = {}

    def capture(self, kind, mode):
        if kind not in KINDS or mode not in MODES:
            raise ValueError("invalid nominal capture obligation")
        query = 16*(1+MODES.index(mode))+1+KINDS.index(kind)
        if query not in self.cache:
            words = [0]*4096
            words[0] = query
            proc = subprocess.run([self.image,"--tasks"],input=FRAME.pack(*words),capture_output=True,timeout=30)
            if proc.stderr or len(proc.stdout)!=FRAME.size:
                raise RuntimeError("invalid capture witness transport")
            response = FRAME.unpack(proc.stdout)
            if response[0]!=query or proc.returncode not in (0,1) or response[10]!=1-proc.returncode:
                raise RuntimeError("inconsistent capture witness verdict")
            self.cache[query] = bool(response[10])
        return self.cache[query]
