"""Resident file/arena/tool service. Only the compiler ELF issues operations."""
from pathlib import Path
import sys

if __package__ in (None,""):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))

from native.driver.stages import normalize_error
from native.stage1.codec import Codec
from native.stage1.guard import install
from native.stage1.w5_port import Platform
from w5.support import Fault


def dispatch(port, name, args):
    codec = port.codec
    if name == "stage":
        port.enter(*args)
    elif name == "pin":
        port.pin()
    elif name in codec._OPS:
        reply = codec.command(name,args)
        if name == "oir_cached":
            port.hit = True
        return reply
    elif name == "cache_probe":
        return port.cache_probe()
    elif name == "cache_store":
        port.cache_store()
    elif name == "hosted":
        return port.hosted()
    elif name == "assemble":
        port.assemble()
    elif name == "link":
        port.tools.link()
    elif name == "elf":
        port.tools.validate()
    elif name == "publish":
        port.publish(args)
    elif name == "result":
        port.result(*args)
    elif name == "reject":
        code = {1:"UnsupportedProfile",2:"HostedEntrySignature",3:"HostedEntryRegion"}[args[0]]
        raise Fault(code,"Core0 driver gate",stage=port.stage or "pin")
    elif name.startswith("fail_") and name[5:].isidentifier():
        raise Fault(name[5:],"native component boundary",stage=port.stage or "driver",
                    status="Unknown" if name == "fail_ResourceLimit" else "Rejected")
    else:
        raise Fault("InvalidEvidence","unknown platform operation",stage="platform")
    return ()


def serve(argv):
    work, source, output, cache, exe, project, revision, store, diagnostics, clean = argv
    work, source, output, exe = map(Path,(work,source,output,exe))
    cache = Path(cache) if cache else None
    codec = Codec(work,source,output,cache,exe,project or None,revision or None,Path(store) if store else None)
    trace = install()
    port = Platform(codec,work,source,output,cache,exe,Path(diagnostics) if diagnostics else None,clean == "1",trace)
    try:
        while line := sys.stdin.buffer.readline(1025):
            if len(line) > 1024 or not line.endswith(b"\n"):
                return 2
            name, *values = line.decode("ascii").split()
            try:
                args = [int(word) for word in values]
                if any(n < 0 or n > 0xffffffff for n in args):
                    raise Fault("InvalidEvidence","platform value outside U32")
                reply = dispatch(port,name,args)
                if any(type(x) is not int or x < 0 or x > 0xffffffff for x in reply):
                    raise Fault("InvalidEvidence","invalid platform response")
                print("OK",*reply,flush=True)
            except Exception as exc:
                status, diagnostic = normalize_error(exc,port.stage or "pin",codec.front or codec)
                port.failure = diagnostic
                print("ERR",3 if status == "Rejected" else 4,flush=True)
    finally:
        codec.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve(sys.argv[1:]))
