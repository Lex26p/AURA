"""Publish or compile the W8.8 driver as canonical Core0 using the registered W5 build."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from native.driver import abi
from native.semantic import build as sharded
from native.semantic.memory_codegen import functions
from w2.tests import programs as c


# Source authoring only. The build lowers these bodies to CJ1. The installed
# controller loads only the resulting checked ELF and never evaluates this text.
SPEC = """
def dFollowing(previous):
    if previous==0:
        return PIN
    if previous==PIN:
        return FRONTEND
    if previous==FRONTEND:
        return SEMANTIC
    if previous==SEMANTIC:
        return OIR
    if previous==OIR:
        return MIR
    if previous==MIR:
        return BACKEND
    if previous==BACKEND:
        return ASSEMBLE
    if previous==ASSEMBLE:
        return LINK
    if previous==LINK:
        return ELF
    if previous==ELF:
        return PUBLISH
    return 0

def dStop(stage, verdict):
    save(STATUS,stage,verdict)
    wr(VERDICT,verdict)
    wr(ACTIVE,0)
    wr(CACHE_MATCH,0)
    for index in range(STAGE_COUNT):
        if cell(STATUS,index+1)==PENDING:
            save(STATUS,index+1,SKIPPED)
    return 1

def dInit(targetLength,profileLength):
    wr(VERDICT,PENDING)
    wr(ACTIVE,0)
    wr(LAST,0)
    wr(CACHE_MATCH,0)
    for index in range(STAGE_COUNT):
        save(STATUS,index+1,PENDING)
        save(REUSED,index+1,0)
    if targetLength!=9 or profileLength!=5:
        return dStop(PIN,REJECTED)
    if cell(TARGET,0)!=108 or cell(TARGET,1)!=105 or cell(TARGET,2)!=110 or cell(TARGET,3)!=117 or cell(TARGET,4)!=120 or cell(TARGET,5)!=45 or cell(TARGET,6)!=120 or cell(TARGET,7)!=54 or cell(TARGET,8)!=52:
        return dStop(PIN,REJECTED)
    if cell(PROFILE,0)!=99 or cell(PROFILE,1)!=111 or cell(PROFILE,2)!=114 or cell(PROFILE,3)!=101 or cell(PROFILE,4)!=48:
        return dStop(PIN,REJECTED)
    return 1

def dNext():
    if rd(VERDICT)>RUNNING:
        return 0
    if rd(ACTIVE):
        return rd(ACTIVE)
    previous=rd(LAST)
    if previous and cell(STATUS,previous)!=ACCEPTED:
        return 0
    stage=dFollowing(previous)
    if not stage or cell(STATUS,stage)!=PENDING:
        return 0
    wr(ACTIVE,stage)
    wr(VERDICT,RUNNING)
    save(STATUS,stage,RUNNING)
    return stage

def dFinish(stage,verdict,reused):
    if stage==0 or stage>STAGE_COUNT or stage!=rd(ACTIVE) or cell(STATUS,stage)!=RUNNING:
        return 0
    if verdict!=ACCEPTED and verdict!=REJECTED and verdict!=UNKNOWN:
        return 0
    if reused and (verdict!=ACCEPTED or rd(CACHE_MATCH)!=stage):
        return 0
    if verdict!=ACCEPTED:
        return dStop(stage,verdict)
    save(STATUS,stage,ACCEPTED)
    save(REUSED,stage,reused)
    wr(LAST,stage)
    wr(ACTIVE,0)
    wr(CACHE_MATCH,0)
    if stage==PUBLISH:
        wr(VERDICT,ACCEPTED)
    return 1

def dReuse(stage):
    wr(CACHE_MATCH,0)
    if stage==0 or stage!=rd(ACTIVE):
        return 0
    for index in range(8):
        if cell(EXPECTED_KEY,index)!=cell(CACHED_KEY,index):
            return 0
    wr(CACHE_MATCH,stage)
    return 1

def dHosted(found,parameterCount,byteResult,externalRegion):
    if found!=1 or parameterCount!=0 or byteResult!=1:
        return 1
    if externalRegion!=0:
        return 2
    return 0
"""


def generate(out, partial):
    constants = {name: getattr(abi, name) for name in (
        "VERDICT", "ACTIVE", "LAST", "CACHE_MATCH", "STATUS", "REUSED", "TARGET", "PROFILE",
        "EXPECTED_KEY", "CACHED_KEY")}
    constants.update((state.upper(), i) for i, state in enumerate(abi.STATES))
    constants.update((stage.upper(), i) for i, stage in enumerate(abi.STAGES, start=1))
    constants["STAGE_COUNT"] = len(abi.STAGES)
    definitions = functions(SPEC, constants)
    for definition in definitions:
        definition["body"]["contract"]["parameters"][0]["type"]["to"]["array"] = abi.WORDS
    entry = c.linear("run", [], "U8", [], c.ret({"u8": 0}))
    raw = c.cj1.encode(c.one("nativeDriver", [entry, *definitions]))
    (out / "driver.cj1").write_bytes(raw)
    # The common W5 component packager seals the literal table for every unit.
    (out / "literals.json").write_bytes(c.cj1.wire([]))
    return {"control": definitions}, {d["id"]: d for d in definitions}, raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    opts = parser.parse_args()
    sharded.link(opts.output.resolve(), generator=generate, jobs=1, pid="nativeDriver",
                 image_name="driver", receipt_format="AURA.NativeDriver/1")
