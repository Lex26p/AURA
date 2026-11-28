"""Keep compiler producers and in-process components out of the Stage 1 data adapter."""
from pathlib import Path
import sys

from w5.support import ROOT, Fault


PRODUCERS = {
    "w1/frontend.py":{"load","resolve","bind_bodies"},
    "w1/resolve.py":{"resolve","run"},
    "w2/semantic.py":{"compile_result","_candidate"},
    "w2/flow.py":{"analyze"}, "w2/memory.py":{"analyze"}, "w2/effects.py":{"describe"},
    "w3/api.py":{"build"}, "w3/graph.py":{"build_function"}, "w3/dependencies.py":{"decorate"},
    "w4/api.py":{"build"}, "w4/layout.py":{"allocate"}, "w4/select_x64.py":{"select_function"},
    "w4/codegen.py":{"emit"}, "w5/driver.py":{"compile_into","build","stages"},
    "native/frontend/reference.py":{"reference"}, "native/frontend/api.py":{"native","load"},
    "native/semantic/api.py":{"analyze","result","compile_result","call"},
    "native/backend/api.py":{"call","oir","mir","assembly"},
    "native/driver/pipeline.py":{"build_native"}, "native/driver/control.py":{"_call"},
}
TOOLS = {"as","ld","objdump","objcopy","nm","readelf","llvm-objdump","llvm-objdump-21"}
COMPILER_MODULES = {
    "w1/references.py","w1/resolve.py","w2/semantic.py","w2/effects.py","w2/flow.py",
    "w2/memory.py","w2/typing_core.py","w2/certificates.py","w2/validator.py",
    "w3/api.py","w3/graph.py","w3/calls.py","w3/dependencies.py","w3/lowering.py",
    "w4/api.py","w4/layout.py","w4/codegen.py","w4/select_x64.py","w4/transfers.py",
    "native/frontend/reference.py","native/driver/pipeline.py","native/driver/control.py",
}


def install():
    trace = {"pythonProducerCalls":0,"nativeLibraryLoads":0,"tools":{}}
    forbidden = {str(ROOT/name):names for name,names in PRODUCERS.items()}
    closed = {str(ROOT/name) for name in COMPILER_MODULES}

    def entered(code, position):
        if code.co_filename in closed or code.co_name in forbidden.get(code.co_filename, ()):
            trace["pythonProducerCalls"] += 1
            raise Fault("ForbiddenProducer", code.co_qualname, stage="platform")
        return sys.monitoring.DISABLE

    def audit(event, args):
        if event == "ctypes.dlopen":
            trace["nativeLibraryLoads"] += 1
            raise Fault("ForbiddenProducer","native library loading in data adapter",stage="platform")
        if event == "subprocess.Popen":
            name = Path(args[0]).name
            if name not in TOOLS:
                raise Fault("InvalidConfiguration","unregistered external tool " + name,stage="platform")
            trace["tools"][name] = trace["tools"].get(name,0) + 1

    sys.monitoring.use_tool_id(3,"AURA stage1 adapter")
    sys.monitoring.register_callback(3,sys.monitoring.events.PY_START,entered)
    sys.monitoring.set_events(3,sys.monitoring.events.PY_START)
    sys.addaudithook(audit)
    return trace
