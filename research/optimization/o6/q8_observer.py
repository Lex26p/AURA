"""Opt-in Q8 observation. Installed outside the repository, together with O2 stage hooks."""
import atexit
from collections import Counter
from functools import wraps
from importlib.machinery import SourceFileLoader
import json
import os
from pathlib import Path
from time import monotonic_ns


def install(directory):
    # Keep O2's mutually exclusive Python clocks and actual tool lifetimes.
    stages=Path(__file__).with_name("stages.py")
    exec(compile(stages.read_bytes(),str(stages),"exec"),{"__file__":str(stages)})
    counts=Counter()
    nested=Counter()
    source_files=Counter()
    def wrap(owner,name,after=None,transform=None):
        fn=getattr(owner,name)
        @wraps(fn)
        def observed(*args,**kwargs):
            before=monotonic_ns()
            if transform:
                args=transform(args)
            result=fn(*args,**kwargs)
            nested[name]+=monotonic_ns()-before
            counts["calls."+name]+=1
            if after:
                after(result)
            return result
        setattr(owner,name,observed)

    def visit(row):
        counts["readNodeVisits"]+=1
        if row.get("kind") in ("function","type","module","abi","interface"):
            counts["readDefinitionVisits"]+=1

    class Nodes(dict):
        def values(self):
            for row in super().values():
                visit(row)
                yield row
        def __getitem__(self,key):
            row=super().__getitem__(key)
            visit(row)
            return row

    class Edges(list):
        def __iter__(self):
            for edge in super().__iter__():
                counts["readEdgeVisits"]+=1
                yield edge

    def counted(args):
        index,*rest=args
        return ({**index,"nodes":Nodes(index["nodes"]),"edges":Edges(index["edges"])},*rest)

    def built(index):
        counts["builtGraphEdges"]+=len(index["edges"])
        counts["builtIndexNodes"]+=len(index["nodes"])
        counts["builtIndexDefinitions"]+=sum(r["kind"] in ("function","type","module","abi","interface")
                                              for r in index["nodes"].values())

    def admitted(result):
        _,_,stats=result
        counts["admissionAnalyzed"]+=len(stats["analyzed"])
        counts["admissionReused"]+=len(stats["reused"])

    original=SourceFileLoader.exec_module
    def module_loaded(loader,module):
        original(loader,module)
        if module.__name__=="ai_query":
            wrap(module,"read",transform=counted)
            wrap(module,"diff")
        elif module.__name__=="ai_index":
            wrap(module,"build",after=built)
        elif module.__name__=="ai_incremental":
            wrap(module,"analyze",after=admitted)
        elif module.__name__=="ai_workspace":
            wrap(module,"materialize")
            wrap(module,"publish")
        elif module.__name__=="ai_patch":
            wrap(module,"apply_patch")
    SourceFileLoader.exec_module=module_loaded
    old_open=Path.open
    def opened(path,*args,**kwargs):
        f=old_open(path,*args,**kwargs)
        if path.suffix==".cj1" and "r" in kwargs.get("mode",args[0] if args else "r"):
            old_read=f.read
            def read(*args):
                data=old_read(*args)
                source_files[str(path)]+=len(data if isinstance(data,bytes) else data.encode("utf-8"))
                return data
            f.read=read
        return f
    Path.open=opened
    def write():
        result={"counts":counts,"inclusiveNs":nested,"cj1ReadBytes":source_files}
        (Path(directory)/f"o6-{os.getpid()}.json").write_text(json.dumps(result))
    atexit.register(write)


if os.environ.get("AURA_O2_TRACE_DIR"):
    install(os.environ["AURA_O2_TRACE_DIR"])
