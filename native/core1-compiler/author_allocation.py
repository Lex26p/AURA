"""Materialize the independent Core0 unit which decides Buf ownership rights."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[1]/"archive/core0-rc1"))
from native.semantic.memory_codegen import functions
from w2.tests import programs as c

SOURCE = """
def reject(code):
    wr(8,code)
    return 0

def analyzeAllocation():
    obligation=rd(0)
    op=rd(1)
    state=rd(2)
    loans=rd(3)
    if obligation==1:
        if op<1 or op>8 or state>4:
            return reject(10)
        if state==1:
            if op==1:
                return reject(1)
            return reject(2)
        if state==2:
            return reject(3)
        if op==1 and not rd(4):
            return reject(4)
        if state>=3 and op<=3:
            return reject(7)
        if state==3 and (op==4 or op==5 or op==8):
            return reject(6)
        if op<=4 and loans:
            return reject(5)
    elif obligation==2:
        if state:
            return reject(8)
        if op==1 and loans:
            return reject(5)
        if op==1 and rd(4):
            return reject(9)
    else:
        return reject(10)
    wr(10,1)
    return 1
"""

if __name__ == "__main__":
    parts = functions(SOURCE,{})
    for part in parts:
        part["body"]["contract"]["parameters"][0]["type"]["to"]["array"] = 4096
    run = c.linear("run",[],"U8",[],c.ret({"u8":0}))
    module = c.mod("allocation",[run,*parts])
    (HERE/"allocation.cj1").write_bytes(c.cj1.encode(c.package("auraCore1Compiler",[module],owner="allocation")))
