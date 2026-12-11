"""Installed ONLY as a temporary sitecustomize in a qualification driver subprocess."""
import json
import os
from pathlib import Path
import struct
import sys


def install():
    if "SH3_TEST_EVENTS" not in os.environ:
        return
    log = Path(os.environ["SH3_TEST_EVENTS"])
    mode = os.environ["SH3_TEST_MODE"]
    root = Path(os.environ["SH3_TEST_ROOT"])
    sys.path[:0] = [str(root/"native/core1-compiler"),str(root/"tools")]
    from frontend import Diagnostic
    from structured_semantic import Analysis
    def event(kind, **values):
        with log.open("a",encoding="utf-8") as stream:
            stream.write(json.dumps({"event":kind,**values})+"\n")
    old_init = Analysis.__init__
    old_registration = Analysis.legacy_registration
    def init(self,model,*args,**kwargs):
        self._watched_module = next((m for m in model["modules"] if m.get("id")=="memoryMap"),None)
        return old_init(self,model,*args,**kwargs)
    def guarded(self,module,mid):
        event("legacy",module=mid)
        if mid=="memoryMap":
            raise Diagnostic("SH3TestLegacyRegistration",mid,"test-producer",None)
        if mid=="console" and self._watched_module is not None:
            selected = self._watched_module
            refs={id(obj):i for i,obj in enumerate([*selected["types"],*selected["functions"]])}
            actual=[]
            for key,obj in self.decls.items():
                if id(obj) in refs:
                    actual.append({"ordinal":len(actual),"ref":refs[id(obj)],"kind":"type",
                                   "key":key,"qualified":self.type_origins[key]})
            for key,(owner,obj) in self.funcs.items():
                if id(obj) in refs:
                    actual.append({"ordinal":len(actual),"ref":refs[id(obj)],"kind":"function",
                                   "key":key,"qualified":owner+"."+key})
            event("consumer",rows=actual)
        return old_registration(self,module,mid)
    Analysis.__init__ = init
    Analysis.legacy_registration = guarded
    if mode != "poison":
        import sh3_wire
        read_frame=sh3_wire.pump
        def faulty(*args):
            raw=bytearray(read_frame(*args))
            event("delivered",bytes=len(raw),mode=mode)
            if mode=="absent":
                return b""
            if mode=="damaged":
                raw[0] ^= 1
            elif mode=="bad-ref":
                struct.pack_into("<Q",raw,72+24,1)
            elif mode=="swap":
                raw[72:248]=raw[160:248]+raw[72:160]
                for i in range(2):
                    struct.pack_into("<QQ",raw,72+88*i+16,i,i)
            else:
                raise ValueError(mode)
            return bytes(raw)
        sh3_wire.pump=faulty
    event("armed",mode=mode)


install()
