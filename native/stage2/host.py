"""Prepare the same frozen Linux platform glue for both W8.10 generations."""
from pathlib import Path

from w5.support import ROOT, check, sha


SOURCE = ROOT / "native/stage1"
# Largest single phase used the 2700-second Stage 0 compiler-unit profile.
PHASE_SECONDS = 2700


def replace_once(text, old, new):
    check(text.count(old) == 1,"BuildIdentity","expected one host source fragment: "+old)
    return text.replace(old,new,1)


def build_sources(out, generation):
    check(type(generation) is int and generation in (1,2),"InvalidConfiguration","compiler generation")
    out=Path(out)
    check((out/"capacity.h").is_file() and (out/"symbols.h").is_file(),"MissingEvidence","compiler host ABI")
    host=(SOURCE/"host.c").read_text(encoding="utf-8")
    substitutions=(
        ('#include "symbols.h"', '#include "symbols.h"\n#include "capacity.h"'),
        ("ARENA_WORDS=2000000","ARENA_WORDS=AURA_WIDE_WORDS"),
        ("/native/stage1/adapter.py","/native/stage2/adapter.py"),
        ('opts.clean ? "1" : "0", (char *)NULL',f'opts.clean ? "1" : "0", "{generation}", (char *)NULL'),
        ("aura-stage1 W8.9 linux-x64 core0",f"aura-stage{generation} W8.10 linux-x64 core0"),
        ("aura-stage1 build PROJECT",f"aura-stage{generation} build PROJECT"),
        ('\\"mode\\":\\"stage1\\"',f'\\"mode\\":\\"stage{generation}\\"'),
        ("/tmp/aura-stage1-XXXXXX",f"/tmp/aura-stage{generation}-XXXXXX"),
        ("limit_resource(RLIMIT_CPU,180)",f"limit_resource(RLIMIT_CPU,{PHASE_SECONDS}UL*10)"),
        ("deadline=now_ms()+180000;",f"deadline=now_ms()+{PHASE_SECONDS}000;"),
        ("alarm(180);",f"alarm({PHASE_SECONDS});"),
        ("if (sigsetjmp(stage_deadline,1)==0) return perform(id);",
         f"deadline=now_ms()+{PHASE_SECONDS}000;\n    alarm({PHASE_SECONDS});\n"
         "    if (sigsetjmp(stage_deadline,1)==0) return perform(id);"),
    )
    for old,new in substitutions:
        host=replace_once(host,old,new)
    codec=(SOURCE/"codec.c").read_text(encoding="utf-8")
    codec=replace_once(codec,'#include "symbols.h"', '#include "symbols.h"\n#include "capacity.h"')
    for slot,default in (("CAP",16384),("NODES",2048),("START",18432),("STOP",20480),
                         ("VALUE",24576),("SELECTED",73200),("PENDING",131069)):
        codec=replace_once(codec,f"F_{slot}={default}",f"F_{slot}=AURA_FRONT_{slot}")
    data={"host.c":host.encode("utf-8"),"codec.c":codec.encode("utf-8"),
          **{name:(SOURCE/name).read_bytes() for name in ("host.h","codec.h")}}
    for name,raw in data.items():
        (out/name).write_bytes(raw)
    return {name:sha(raw) for name,raw in data.items()}
