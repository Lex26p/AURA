"""Independent test-only Linux ABI calls into the assembler's ET_REL output.

The suite links disposable shared objects, invokes them in a child with a wall-clock
limit, and deletes them with the test directory. Production W4 never links an image.
"""
import ctypes as ct
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import traceback

from w3.tests.observations import oir_run

U8, U32, PTR = ct.c_uint8, ct.c_uint32, ct.c_void_p
TAGS = {"Overflow":1, "Underflow":2, "OutOfRange":3, "Bounds":4, "ShortWrite":5, "WriteFailure":6}


def eq(actual, expected, rule):
    if type(actual) is not type(expected) or actual != expected:
        raise AssertionError(f"{rule}: expected {expected!r}, observed {actual!r}")


def tool(args, **kw):
    p=subprocess.run(args,capture_output=True,timeout=45,**kw)
    if p.returncode:
        raise AssertionError(f"{args[0]} returned {p.returncode}: "+p.stderr.decode(errors="replace")[:1000])
    return p.stdout


def isolated(work):
    with tempfile.TemporaryDirectory(prefix="aura-w4-child-") as folder:
        result=Path(folder)/"response.json"
        pid=os.fork()
        if not pid:
            signal.signal(signal.SIGALRM,signal.SIG_DFL)
            signal.alarm(30)
            try:
                data=work()
                result.write_text(json.dumps({"ok":data}),encoding="utf8")
                os._exit(0)
            except BaseException:
                result.write_text(json.dumps({"error":traceback.format_exc(limit=8)}),encoding="utf8")
                os._exit(1)
        _,wait=os.waitpid(pid,0)
        status=os.waitstatus_to_exitcode(wait)
        if status or not result.is_file():
            evidence=result.read_text(encoding="utf8") if result.is_file() else "no child response"
            raise AssertionError(f"native harness exit {status}: {evidence[:1500]}")
        return json.loads(result.read_bytes())["ok"]


class Library:
    def __init__(self, folder, name, assembly, manifest):
        self.syms={f["id"][-1]:f["symbol"] for f in manifest["functions"]}
        self.so=Path(folder)/(name+".so")
        src=Path(folder)/(name+".s")
        obj=Path(folder)/(name+".o")
        src.write_text(assembly,encoding="utf8")
        tool(["as","--64","-o",str(obj),str(src)])
        tool(["ld","-shared","-Bsymbolic","-z","noexecstack","-o",str(self.so),str(obj)])
        self.lib=ct.CDLL(str(self.so))

    def fn(self, name, ret, args):
        raw=getattr(self.lib,self.syms[name])
        return ct.CFUNCTYPE(ret,*args)(ct.cast(raw,PTR).value)

    def out8(self, name, args, argtypes, expected):
        raw=(U8*8)(*[0xA5]*8)
        self.fn(name,None,[PTR,*argtypes])(raw,*args)
        b=bytes(raw)
        if "ok" in expected:
            norm=bytes(4)+int(expected["ok"]).to_bytes(4,"little")
        else:
            norm=bytes([TAGS[expected["err"]]])+bytes(7)
        eq(b,norm,"registered out8 codec "+name+" "+str(args))
        return b.hex()


def u8_oracle(lib, graph, table):
    evidence=[]
    for case in table:
        n=case["n"]
        want=dict(case["expected"])
        where=want.pop("at",None)
        record=oir_run(graph,"twiceMinusOne",[n])
        eq(record["termination"],{"return":want},"independent OIR observation")
        if where:
            eq(record["errors"][0][1].split(".")[1],where,"first OIR failure location")
        raw=lib.out8("twiceMinusOne",[n],[U8],want)
        evidence.append({"n":n,"raw":raw,"expected":case["expected"]})
    return {"count":len(evidence),"observations":evidence}


def numeric(lib, graph, table):
    evidence=[]
    for case in table:
        op,args,want=case["op"],case["args"],case["expected"]
        name="test."+op
        eq(oir_run(graph,name,args)["termination"],{"return":want},"OIR against W0 "+op)
        if isinstance(want,dict):
            raw=lib.out8(name,args,[U32]*len(args),want)
        else:
            raw=lib.fn(name,U32,[U8])(*args)
            eq(raw,want,"zero extension")
        evidence.append({**case,"observed":raw})
    # Exercise both sides of every unsigned comparison, including high sign bits.
    comparisons={"eq":lambda x,y:x==y,"ne":lambda x,y:x!=y,"lt":lambda x,y:x<y,
                 "le":lambda x,y:x<=y,"gt":lambda x,y:x>y,"ge":lambda x,y:x>=y}
    count=0
    for tag,t,maximum in (("u8",U8,255),("u32",U32,4294967295)):
        for op,relation in comparisons.items():
            invoke=lib.fn("test."+tag+"."+op,U32,[t,t])
            for a,b in ((0,maximum),(maximum,0),(maximum,maximum),(maximum//2+1,maximum//2)):
                eq(invoke(a,b),int(relation(a,b)),"unsigned "+tag+"."+op)
                count+=1
    add=lib.fn("test.u8.add.checked",U32,[U8,U8])
    eq([add(127,128),add(128,128),add(255,1)],[255,256,256],"narrow EAX overflow codec")
    mul=lib.fn("test.u8.mul.checked",U32,[U8,U8])
    sub=lib.fn("test.u8.sub.checked",None,[PTR,U8,U8])
    out=(U8*8)()
    for a in range(256):
        for b in range(256):
            eq(add(a,b),min(256,a+b),"U8 add raw EAX")
            eq(mul(a,b),min(256,a*b),"U8 multiply raw EAX")
            # Alternate prefills expose a callee that omits reserved-byte writes.
            for k in range(8):out[k]=0xA5 if b%2 else 0x5A
            sub(out,a,b)
            expected=(bytes(4)+(a-b).to_bytes(4,"little") if a>=b else b"\x02"+bytes(7))
            eq(bytes(out),expected,"U8 sub raw out8")
    # The input and result channels are tested independently of W4 layout code.
    from w1.wire import cj1
    echoed={}
    for form in cj1.data("catalog/results.json")["forms"]:
        target="echo."+form["id"]
        if form["codec"]=="eax.u8-overflow/1":
            invoke=lib.fn(target,U32,[U32])
            actual=[invoke(i) for i in (0,255,256)]
            eq(actual,[0,255,256],"compact return and parameter")
            echoed[form["id"]]=actual
            continue
        use=lib.fn(target,None,[PTR,PTR])
        payload={"Unit":0,"U8":215,"U32":0xFF001122}[form["payload"]]
        variants=[bytes(4)+payload.to_bytes(4,"little")]+[bytes([tag])+bytes(7) for tag in form["err"].values()]
        observed=[]
        for blob in variants:
            buf=(U8*8).from_buffer_copy(blob);dest=(U8*8)(*[0xC5]*8)
            use(dest,buf);eq(bytes(dest),blob,"out8 return and parameter "+form["id"])
            observed.append(bytes(dest).hex())
        echoed[form["id"]]=observed
    return {"vectors":evidence,"unsignedComparisons":count,"u8Eax":[255,256,256],"exhaustiveU8BinaryCalls":3*256*256,"registeredCodecs":echoed}


class Parcel(ct.Structure):
    _fields_=[("prefix",U8),("mass",U32),("suffix",U8)]


def ABI(lib, folder):
    # External C caller makes a direct ABI call via a function pointer. The
    # independently written register canary checks all nonvolatile GP registers.
    c=Path(folder)/"caller.c"
    c.write_text("""#include <stdint.h>
typedef uint32_t (*F)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
uint32_t c_call(F f) {return f(1,2,3,4,0xFEEDBA98u,6,7,8,9);}
""",encoding="ascii")
    asm=Path(folder)/"guard.s"
    regs=["rbp","rbx","r12","r13","r14","r15"]
    guard=[".intel_syntax noprefix",".text",".globl guards","guards:"]
    guard += ["push "+r for r in regs]
    guard += ["sub rsp, 40","mov QWORD PTR [rsp+24], rdi"]
    guard += [f"mov {r}, {0x100001+i*187}" for i,r in enumerate(regs)]
    guard += [f"mov {r}, {i+1}" for i,r in enumerate(("edi","esi","edx","ecx","r8d","r9d"))]
    guard += ["mov QWORD PTR [rsp], 7","mov QWORD PTR [rsp+8], 8","mov QWORD PTR [rsp+16], 9",
              "call QWORD PTR [rsp+24]","cmp eax, 5","jne .Lbad"]
    for i,r in enumerate(regs):
        guard += [f"cmp {r}, {0x100001+i*187}", "jne .Lbad"]
    guard += ["mov eax, 1","jmp .Lexit",".Lbad:","xor eax, eax",".Lexit:","add rsp, 40"]
    guard += ["pop "+r for r in reversed(regs)] + ["ret",'.section .note.GNU-stack,"",@progbits']
    asm.write_text("\n".join(guard)+"\n",encoding="ascii")
    bridge=Path(folder)/"abi-probe.so"
    tool(["gcc","-O2","-fPIC","-shared","-o",str(bridge),str(c),str(asm)])
    peer=ct.CDLL(str(bridge))
    ptr=ct.cast(getattr(lib.lib,lib.syms["run"]),PTR)
    for k,expected in (("c_call",0xFEEDBA98),("guards",1)):
        f=getattr(peer,k); f.argtypes=[PTR];f.restype=U32
        eq(f(ptr),expected,k)
    actual={}
    for n in (1,6,9):
        args=[0x80001000+i for i in range(n)]
        actual[str(n)]=lib.fn("arg"+str(n),U32,[U32]*n)(*args)
        eq(actual[str(n)],args[-1],"incoming ABI argument "+str(n))
    return {"externalC":0xFEEDBA98,"regOrStack":actual,"calleePreserved":regs,"rspRestored":True}


def port_probe(lib):
    data=bytes((i%251 for i in range(8192)))
    buff=(U8*len(data)).from_buffer_copy(data)
    original=os.dup(1)
    req=lambda exp:lib.out8("run",[buff],[PTR],exp)
    try:
        with tempfile.TemporaryFile() as sink:
            os.dup2(sink.fileno(),1)
            ok=req({"ok":8192});sink.seek(0)
            eq(sink.read(),data,"successful stdout bytes in order")
        r,w=os.pipe2(os.O_NONBLOCK)
        try:
            capacity=fcntl.fcntl(w,fcntl.F_SETPIPE_SZ,4096)
            eq(capacity,4096,"pipe capacity for forced short write")
            os.dup2(w,1); short=req({"err":"ShortWrite"})
            prefix=os.read(r,8192);eq(prefix,data[:4096],"retained short-write prefix")
        finally:
            os.close(r);os.close(w)
        os.close(1); failure=req({"err":"WriteFailure"})
    finally:
        os.dup2(original,1);os.close(original)
    return {"requestBytes":8192,"success":ok,"short":short,"prefixLength":len(prefix),"error":failure}


def notify_probe(lib):
    from_socket, to_socket=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    original=os.dup(1)
    try:
        os.dup2(to_socket.fileno(),1)
        returned=lib.fn("run",U32,[])()
    finally:
        os.dup2(original,1);os.close(original);to_socket.close()
    with from_socket:
        messages=[]
        while chunk:=from_socket.recv(256):
            messages.append(list(chunk))
    eq((returned,messages),(39,[[87,0],[52,0]]),"two independent external transactions")
    pid=os.fork()
    if not pid:
        os.close(1)
        lib.fn("run",U32,[])()
        os._exit(120)
    code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    eq(code,74,"laboratory port hard stop")
    return {"return":returned,"requests":messages,"hardStop":code}


def example(name, lib, graph, folder):
    if name=="arguments":
        return ABI(lib,folder)
    if name=="port":
        return port_probe(lib)
    if name=="notify":
        return notify_probe(lib)
    if name=="pressure":
        values=[(211-7*i)%256 for i in range(11)]
        result=(U32*12)()
        lib.fn("run",None,[PTR]+[U8]*11)(result,*values)
        eq(list(result),[*values,values[0]],"spills, hidden out pointer and stack arguments")
        return {"arguments":values,"valuesAfterCall":list(result)}
    if name=="records":
        p=Parcel()
        lib.fn("make",None,[PTR,U8,U32,U8])(ct.byref(p),19,0xCAFECAFE,241)
        eq((p.prefix,p.mass,p.suffix),(19,0xCAFECAFE,241),"aggregate result buffer")
        eq(lib.fn("mass",U32,[PTR])(ct.byref(p)),p.mass,"typed pointer argument")
        eq(lib.fn("run",U32,[U32])(0xABCD4321),0xABCD4321,"internal aggregate call")
        return {"size":ct.sizeof(p),"massOffset":Parcel.mass.offset,"mass":p.mass}
    if name=="indexed":
        out=[]
        for i in (0,3,4,0xFFFFFFFF):
            v=(U32*4)(8,3,10,59);w=0xFFFF0005
            result=lib.fn("run",U32,[PTR,U32,U32])(v,i,w)
            wanted=[8,3,10,59]
            if i<4:wanted[i]=w
            eq(list(v),wanted,"bounds guard before memory")
            eq(result,w if i<4 else 0xFFFFFFFF,"bounds result")
            out.append({"index":i,"result":result,"memory":list(v)})
        return out
    if name=="history":
        out=[]
        for old,new in ((0xFFFFFFFF,1),(1,0xFFFFFFFF),(6,6)):
            v=U32(old)
            result=lib.fn("run",U32,[PTR,U32])(ct.byref(v),new)
            o=oir_run(graph,"run",["cell",new],{"cell":old})
            eq(o["termination"],{"return":old<new},"OIR expected observation")
            eq(result,int(old<new),"native comparison uses original and updated contents")
            eq(v.value,o["memory"]["cell"],"committed native memory")
            out.append({"before":old,"after":v.value,"result":result,"oirEvents":o["events"]})
        return out
    if name=="arithmetic":
        rows=[]
        for n in (0,1,50,51,52,255):
            want={"err":"Underflow"} if n==0 else {"err":"Overflow"} if n>51 else {"ok":5*n-3}
            raw=lib.out8("run",[n],[U8],want)
            eq(oir_run(graph,"run",[n])["termination"],{"return":want},"competing errors")
            rows.append({"n":n,"observed":raw})
        return rows
    spec={"swap":([U32,U32,U8],[(0xFFFFFF00,17,0),(0xFFFFFF00,17,1)], [0xFFFFFF00,17]),
          "borrowed":([U32],[(0,), (0xFEDCBA98,)], [0,0xFEDCBA98]),
          "imported":([U32],[(0,), (2147483657,),(2147483658,),(0xFFFFFFFF,)], [178,178,247,247]),
          "enum":([U32],[(0,),(1,),(2,)], [0x80000000,17,0xFFFFFFFF])}
    ts,inputs,wanted=spec[name]; raw=lib.fn("run",U32,ts)
    observed=[raw(*args) for args in inputs];eq(observed,wanted,name)
    return {"inputs":inputs,"observed":observed}
