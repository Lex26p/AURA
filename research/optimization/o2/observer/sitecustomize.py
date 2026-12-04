"""Opt-in OBS-01 hooks. Copy this file outside the repository before running."""
import os


def install(directory):
    import atexit
    from collections import Counter
    from functools import wraps
    from importlib.machinery import SourceFileLoader
    import json
    from pathlib import Path
    import subprocess
    import sys
    from time import monotonic_ns

    # Compiler hosts in these two scenarios are single-threaded. Nested scopes
    # partition each host's wall timeline; waits for another Python are excluded.
    stage = "driver"
    last = monotonic_ns()
    times, calls, counts, inclusive = Counter(), Counter(), Counter(), Counter()

    def switch(next_stage):
        nonlocal stage, last
        now = monotonic_ns()
        times[stage] += now-last
        previous, stage, last = stage, next_stage, now
        return previous

    def timed(fn, name, after=None):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            previous = switch(name)
            started = last
            try:
                result = fn(*args,**kwargs)
                if after is not None:
                    after(args,result)
                return result
            finally:
                switch(previous)
                calls[name] += 1
                if fn.__name__ in ("read_machine","encode","inspect_function","observe"):
                    inclusive[fn.__module__+"."+fn.__name__] += last-started
        return wrapper

    bindings = {
        "structured_build":{"resolve":"modules","analyze":"semantic"},
        "core1_profile":{"read_project_with_size":"decode"},
        "ai_workspace":{"read_sources":"readCJ1","snapshot":"readCJ1","publish":"publication"},
        "consistency_inputs":{"capture":"readCJ1","verify_sources":"consistency"},
        "ai_index":{"build":"graphs","anchors":"graphs","track":"graphs"},
        "ai_graph":{"connect":"graphs","cycle_route":"graphs"},
        "structured_semantic":{"Analysis.__init__":"semantic","Analysis.run":"semantic",
                               "Analysis.instance":"generics","Analysis.layout":"types"},
        "ai_incremental":{"CachedAnalysis.instance":"generics","analyze":"semantic"},
        "consistency_semantic":{"effect_set":"effects","complete":"effects","sir":"sir",
                                "OccurrenceCapture.block":"semantic",
                                "OccurrenceCapture.operations":"semantic"},
        "data_ownership":{"OwnedBody.available":"ownership","OwnedBody.consume":"ownership",
                          "OwnedBody.initialize":"ownership","OwnedBody.check_exit":"ownership",
                          "OwnedBody.join":"ownership","OwnedBody.stable_during":"ownership"},
        "structured_backend":{"compile_native":"backend","encode":"backend"},
        "flow_build":{"build":"carrier"},
        "consistency_gate":{"verify_ir":"consistency","verify_output":"consistency",
                            "publish_verified":"publication","chain":"consistency"},
        "consistency_native":{"observe":"consistency","attest":"consistency","verify":"consistency",
                              "carrier":"carrier"},
        "consistency_machine":{"read_machine":"consistency","linked_symbols":"consistency"},
        "consistency_operands":{"inspect_function":"consistency"},
        "consistency_link":{"reproduce":"consistency"},
        "publication":{"publish":"publication"},
    }

    def patch_module(module):
        name = module.__name__.rsplit(".",1)[-1]
        if name == "structured_semantic":
            def analysis(args,result):
                reused = getattr(args[0],"reused",())
                counts["definitionsAnalyzed"] += len(result["functions"])-len(reused)
                counts["definitionsReused"] += len(reused)
        if name == "structured_backend":
            shared = "functions" in module.Function.__init__.__code__.co_varnames[:4]
            index_site = "encode" if shared else "Function.__init__"
            def function_index(args,result):
                plan = args[0] if shared else args[1]
                counts["functionIndexes"] += 1
                counts["functionIndexInserts"] += len(plan["functions"])
            if not shared:
                module.Function.__init__ = timed(module.Function.__init__,"backend",function_index)
        if name == "consistency_machine":
            def machine(args,result):
                obj,_,instructions = result
                counts["comparedInstructions"] += len(instructions)
                counts["comparedInstructionBytes"] += sum(len(entry[2]) for entry in instructions.values())
        if name == "consistency_operands":
            indexed = "edges_by_owner" in module.inspect_function.__code__.co_varnames
            def branches(args,result):
                edges,operations = len(result[0]["edges"]),len(args[1]["operations"])
                counts["checkedEdges"] += edges
                counts["checkedOperations"] += operations
                counts["branchMembershipComparisons"] += 0 if indexed else edges*operations
                if indexed:
                    counts["branchIndexInserts"] += edges
                    counts["branchLookups"] += operations
        if name == "consistency_native" and "edges_by_owner" in module.observe.__code__.co_varnames:
            def branch_index(args,result):
                counts["branchIndexes"] += 1
        for dotted,label in bindings.get(name,{}).items():
            owner = module
            parts = dotted.split(".")
            if len(parts)==2:
                owner = getattr(module,parts[0])
            method = parts[-1]
            if not hasattr(owner,method):
                raise RuntimeError("unrecognized OBS hook "+name+"."+dotted)
            after = None
            if name=="structured_semantic" and dotted=="Analysis.run": after=analysis
            if name=="structured_backend" and index_site==dotted: after=function_index
            if name=="consistency_machine" and method=="read_machine": after=machine
            if name=="consistency_operands" and method=="inspect_function": after=branches
            if name=="consistency_native" and method=="observe" and "branch_index" in locals(): after=branch_index
            setattr(owner,method,timed(getattr(owner,method),label,after))
        if name=="elf" and hasattr(module,"File") and "/w5/" in str(module.__file__):
            real_data = module.File.data
            @wraps(real_data)
            def section_data(*args):
                result=real_data(*args)
                caller=sys._getframe(1)
                if caller.f_code.co_name=="read_machine" and caller.f_globals["__name__"]=="consistency_machine":
                    counts["fullSectionSlices"]+=1
                    counts["fullSectionSliceBytes"]+=len(result)
                return result
            module.File.data=section_data
        if name=="structured_build" and hasattr(module,"verify_linked_image"):
            def prefix(args,result):
                counts["magicProbeReadBytes"]+=4
            module.verify_linked_image=timed(module.verify_linked_image,"consistency",prefix)

    original_exec = SourceFileLoader.exec_module
    def run_module(loader,module):
        original_exec(loader,module)
        if module.__name__.rsplit(".",1)[-1] in bindings or module.__name__=="w5.elf":
            patch_module(module)
    SourceFileLoader.exec_module=run_module

    # Include direct reads of the root CJ1 as well as complete module reads.
    original_open=Path.open
    def source_open(path,*args,**kwargs):
        stream=original_open(path,*args,**kwargs)
        mode=kwargs.get("mode",args[0] if args else "r")
        if path.suffix==".cj1" and "r" in mode:
            stream.read=timed(stream.read,"readCJ1")
        return stream
    Path.open=source_open
    original_read=Path.read_bytes
    read_source=timed(original_read,"readCJ1")
    def read_bytes(path):
        if path.suffix==".cj1": return read_source(path)
        result=original_read(path)
        if path.name=="structured-program":
            caller=sys._getframe(1)
            if caller.f_globals.get("__name__")=="structured_build" and caller.f_code.co_name=="build":
                counts["magicProbeReadBytes"]+=len(result)
                counts["magicFullBuffers"]+=1
        return result
    Path.read_bytes=read_bytes

    original_loads=json.loads
    decode=timed(original_loads,"decode")
    def loads(*args,**kwargs):
        caller=sys._getframe(1)
        if (caller.f_globals.get("__name__"),caller.f_code.co_name) in {
            ("structured_build","resolve"),("consistency_inputs","verify_sources"),
            ("ai_workspace","read_sources"),("core1_profile","read_project_with_size")}:
            return decode(*args,**kwargs)
        return original_loads(*args,**kwargs)
    json.loads=loads

    original_run=subprocess.run
    def run(*args,**kwargs):
        argv=args[0] if args else kwargs["args"]
        program=os.path.basename(os.fspath(argv[0])) if isinstance(argv,(tuple,list)) else ""
        tool=program.rsplit("-",1)[-1]
        if "python" in program or program in ("sh","bash","aura","aura-ai"):
            return timed(original_run,"childWait")(*args,**kwargs)
        if tool in ("as","ld","ld.bfd","ld.gold","cc","gcc") or "gcc-" in program:
            return timed(original_run,"toolchain")(*args,**kwargs)
        return original_run(*args,**kwargs)
    subprocess.run=run

    def finish():
        switch("finished")
        record={"pid":os.getpid(),"entry":os.path.basename(sys.argv[0]),"stageNs":dict(times),
                "calls":dict(calls),"counts":dict(counts),"nestedNs":dict(inclusive)}
        path=Path(directory)/f"python-{os.getpid()}.json"
        path.write_text(json.dumps(record,sort_keys=True)+"\n")
    atexit.register(finish)


if os.environ.get("AURA_O2_TRACE_DIR"):
    install(os.environ["AURA_O2_TRACE_DIR"])
