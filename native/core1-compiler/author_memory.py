"""Materialize the compiler's independently compiled Core0 memory module."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "archive/core0-rc1"))
from native.semantic.memory_codegen import functions
from w2.tests import programs as c

# Header 0..7 contains the request. The C transport clears response 8..15.
# Every elementary decision, including uncertain interval overlap, runs in
# the Stage 2 object. Flags represent known U32 values without sentinels.
SOURCE = """
def reject(code):
    wr(8,code)
    return 0

def interval(start,end,startKnown,endKnown):
    return startKnown and endKnown and start==end

def ranges():
    if rd(4) and rd(5) and rd(1)>rd(2):
        return reject(1)
    if rd(6):
        if rd(5) and rd(2)>rd(3):
            return reject(2)
        if rd(4) and rd(1)>rd(3):
            return reject(2)
    if rd(4) and rd(5) and rd(6):
        wr(11,rd(2)-rd(1))
        wr(12,1)
    return 1

def position(index,length,indexKnown,lengthKnown,allowEnd):
    if lengthKnown:
        if not allowEnd and not length:
            return reject(2)
        if indexKnown:
            if index>length or (not allowEnd and index==length):
                return reject(2)
            wr(11,index)
            wr(12,1)
    return 1

def conflicts():
    if rd(7)>680:
        return reject(11)
    if interval(rd(2),rd(3),rd(5),rd(6)):
        return 1
    for i in range(rd(7)):
        row=16+i*6
        if rd(row)!=rd(1):
            continue
        if not rd(4) and not rd(row+1):
            continue
        start=rd(row+2)
        end=rd(row+3)
        startKnown=rd(row+4)
        endKnown=rd(row+5)
        if interval(start,end,startKnown,endKnown):
            continue
        if rd(6) and startKnown and rd(3)<=start:
            continue
        if endKnown and rd(5) and end<=rd(2):
            continue
        wr(9,i+1)
        return reject(4)
    return 1

def access(state,mode,write):
    if state==2:
        return reject(5)
    if state==1:
        return reject(6)
    if state or mode>1:
        return reject(12)
    if write and not mode:
        return reject(7)
    return 1

def analyzeBorrow():
    op=rd(0)
    if op==1:
        if not ranges():
            return 0
    elif op==2:
        if not position(rd(1),rd(2),rd(4),rd(5),0):
            return 0
    elif op==3:
        if rd(4) and rd(5):
            if rd(1)>4294967295-rd(2):
                return reject(3)
            wr(11,rd(1)+rd(2))
            wr(12,1)
    elif op==4:
        if not conflicts():
            return 0
    elif op==5:
        if not access(rd(1),rd(2),rd(3)):
            return 0
    elif op==6:
        if rd(2):
            return reject(8)
        if not access(rd(1),0,0):
            return 0
    elif op==7:
        if not access(rd(1),rd(2),1):
            return 0
        if not position(rd(3),rd(4),rd(5),rd(6),1):
            return 0
    elif op==8:
        if rd(1):
            return reject(9)
    elif op==9:
        return reject(10)
    elif op==10:
        if rd(1)!=rd(2):
            return reject(13)
    else:
        return reject(12)
    wr(10,1)
    return 1
"""

if __name__ == "__main__":
    definitions = functions(SOURCE, {})
    for definition in definitions:
        definition["body"]["contract"]["parameters"][0]["type"]["to"]["array"] = 4096
    run = c.linear("run", [], "U8", [], c.ret({"u8":0}))
    module = c.mod("memory", [run, *definitions])
    (HERE/"memory.cj1").write_bytes(c.cj1.encode(c.package("auraCore1Compiler",[module],owner="memory")))
