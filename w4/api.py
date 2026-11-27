"""Public W4 handoff. Only immutable W3 results or independently pinned OIR are admitted."""
from w1.wire import Where, bound_tokens, cj1
from .control import attach_predecessors
from .isa import ABI, PROFILE
from .layout import allocate, check_stack_paths
from .model import HEADER, codecs, machine_function, source, static_images, symbol_tables
from .validation import check_mir
from .wire import BACKEND, DEFAULT_BUDGET, ERRORS, FORMAT, MAX_BYTES, MachineResult, Problem, mir_hash, problem, same, snapshot


def build(oir, *, expected_oir_hash=None, budget=DEFAULT_BUDGET):
    from .select_x64 import select_function
    try:
        src=source(oir,expected_oir_hash,budget)
        functions=[]; plans={}; total=0; size=0
        for fn in src["functions"]:
            plan=allocate(fn,src,budget=budget)
            raw=select_function(fn,src,plan)
            total+=sum(len(b["instructions"]) for b in raw)
            if total>budget:raise Problem("ResourceLimit","machine selection budget")
            attach_predecessors(raw)
            f=machine_function(fn,src,plan,raw)
            size+=len(cj1.wire(f))
            if size>MAX_BYTES:raise Problem("ResourceLimit","machine generation output budget")
            functions.append(f); plans[tuple(fn["id"])]=plan
        paths=check_stack_paths(src,plans)
        for fn in functions:
            fn["stackPathBytes"]=paths[tuple(fn["id"])]
        m={k:src[k] for k in HEADER}
        m.update(format=FORMAT,backend=BACKEND,isa=PROFILE,abi=ABI,functions=functions,codecs=codecs(),statics=static_images(src))
        m["symbols"],m["relocations"]=symbol_tables(functions,m["statics"])
        m["mirHash"]=mir_hash(m)
        check_mir(m,src,budget)
        data=cj1.wire(m)
        bound_tokens(data,Where(revision=src["revision"]))
        return MachineResult(src["revision"],src["root"],src["oirHash"],m["mirHash"],data)
    except Problem:
        raise
    except ERRORS as exc:
        raise problem(exc) from exc


def validate(mir, oir=None, *, expected_oir_hash=None, budget=DEFAULT_BUDGET):
    try:
        m=mir.model() if isinstance(mir,MachineResult) else snapshot(mir,budget)
        if expected_oir_hash is not None:
            same(m.get("oirHash"),expected_oir_hash,"requested OIR and MIR input","/oirHash","SnapshotMismatch")
        try:
            src=source(oir,expected_oir_hash,budget) if oir is not None else None
        except Problem as exc:
            if exc.code!="InvalidEvidence": raise
            src=None
        return check_mir(m,src,budget)
    except ERRORS as exc:
        return problem(exc).report()


def verify_lowering(oir,mir,*,expected_oir_hash=None,budget=DEFAULT_BUDGET):
    return validate(mir,oir,expected_oir_hash=expected_oir_hash,budget=budget)
