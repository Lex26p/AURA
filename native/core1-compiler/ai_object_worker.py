"""Single-build adapter for the original R16 driver; invoked in a private subprocess."""
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import cli
import bootstrap  # configure the original archive import path
import allocation_link
from ai_common import Fault, require
from ai_incremental import environment
from consistency_gate import verify_ir
from consistency_inputs import match
from core1_profile import ProfileError, read_project_with_size
from frontend import Diagnostic
from publication import canonical, digest, file_hash
import structured_build
import structured_backend


@contextmanager
def binding(module,name,value):
    old=getattr(module,name)
    setattr(module,name,value)
    try:
        yield
    finally:
        setattr(module,name,old)


class ObjectReuse:
    def __init__(self,previous,expected,compiler,provider,component=None):
        self.pins={}
        self.sources={}
        self.link={}
        self.rebuilt=[]
        self.reused=[]
        self.original=allocation_link.command
        if previous:
            output=Path(previous)
            image=output.resolve(strict=True)
            if output.is_symlink() and image.name=="image":
                self.ir=image.parent/"ir"
                receipt=image.parent/"manifest.json"
            else:
                self.ir=Path(str(output)+".build")
                receipt=Path(str(output)+".manifest.json")
            m=json.loads(receipt.read_bytes())
            if m.get("sh2Control") != component:
                return
            verify_ir(self.ir,image,m,None,compiler,provider,expected_id=expected)
            self.pins=m["intermediates"]
            self.link=json.loads((self.ir/"runtime-link.json").read_bytes())
            self.sources=self.link["sources"]
            old=json.loads((self.ir/"semantic-plan.json").read_bytes())
            self.region_source=("execution_regions.c" if old.get("executionModel") else
                                "machine_regions.c" if old.get("machineModel") else "regions.c")

    def same_inputs(self,tool,options,source,name):
        if name not in self.pins:
            return False
        if source.suffix==".s":
            expected="execution-workers.s" if name=="execution-worker-bindings.o" else Path(name).with_suffix(".s").name
            return (source.name==expected and options==["--64"] and tool==Path(shutil.which("as")).resolve()
                    and self.pins.get(expected)==file_hash(source))
        records={"structured-runtime.o":("structured.c",self.link["ccFlags"]),
                 "regions.o":(self.region_source,self.link["ccFlags"]),
                 "execution-ownership.o":("execution_ownership.c",[*self.link["ccFlags"],"-pthread"]),
                 "machine-devices.o":("machine_devices.c",self.link["ccFlags"]),
                 "execution-workers.o":("execution_workers.c",self.link.get("workerCCFlags"))}
        return (name in records and source.parent==allocation_link.RUNTIME and
                (source.name,options)==records[name] and tool==Path(shutil.which("cc")).resolve() and
                self.sources.get(source.name)==file_hash(source))

    def command(self,args,cwd):
        if len(args)>4 and args[-2]=="-o":
            target=Path(args[-1])
            source=Path(args[-3])
            if target.suffix==".o" and source.suffix in (".c",".s") and target.parent==cwd:
                name=target.name
                if self.same_inputs(Path(args[0]),args[1:-3],source,name):
                    shutil.copyfile(self.ir/name,target)
                    match(target,self.pins[name],"ObjectIdentity")
                    self.reused.append(name)
                    return ""
                self.rebuilt.append(name)
        return self.original(args,cwd)

    def compile(self,original,*args,**kwargs):
        # Only emission can read the object cache. GNU listing, standalone
        # R16 reconstruction and all links retain their ordinary commands.
        import machine_abi_backend, execution_link
        with ExitStack() as hooks:
            for module in (structured_backend,machine_abi_backend,execution_link,allocation_link):
                hooks.enter_context(binding(module,"command",self.command))
            return original(*args,**kwargs)


def main(request):
    source=Path(request["source"])
    output=Path(request["output"])
    compiler=Path(request["compiler"])
    provider=Path(request["provider"]) if request.get("provider") else None
    with TemporaryDirectory(dir=output.parent) as temporary:
        work=Path(temporary)
        captured=work/"source.cj1"
        shutil.copyfile(source,captured)
        model,profile,size=read_project_with_size(captured)
        require(profile=="Core1","BuildFailed","structured Core1 project required")
        from sh2_control import ModuleControl, configured_identity, configured_path
        path=configured_path()
        control=ModuleControl(path) if path is not None else None
        model,modules=structured_build.resolve(model,source.resolve().parent,size,control=control)
        image,producer=cli.pinned_compiler(compiler,model)
        plan=request["plan"]
        def admission(resolved,native):
            require(request["sourceHash"]==digest(canonical(resolved)) and request["planHash"]==digest(canonical(plan)),
                    "ValidationFailed","source or plan changed before build",reason="StaleSemanticPlan")
            require(environment(resolved,native)==request["environment"],"ValidationFailed",
                    "compiler changed after admission",reason="StaleCache")
            return plan
        if control is not None:
            admission(model,image)
        reuse=ObjectReuse(request.get("previous"),request.get("previousID"),compiler,provider,configured_identity())
        origin={"project":file_hash(captured),**modules}
        original=structured_backend.compile_native
        with binding(structured_build,"analyze",admission),binding(structured_backend,"compile_native",
                lambda *a,**kw:reuse.compile(original,*a,**kw)):
            result=structured_build.build(model,output,work,image,producer,origin,provider,
                                          source_path=source,compiler_path=compiler,control=control)
            if control is not None:
                require(json.loads((work/"semantic-plan.json").read_bytes())==plan,"ValidationFailed",
                        "controlled admission differs from the accepted plan",reason="StaleSemanticPlan")
        return {**result,"objects":{"rebuilt":reuse.rebuilt,"reused":reuse.reused}}


if __name__=="__main__":
    try:
        result=main(json.load(sys.stdin))
    except (Fault,Diagnostic,ProfileError) as exc:
        result={"status":"Rejected","code":exc.code,"detail":getattr(exc,"detail",str(exc)),
                "context":getattr(exc,"context",{}),"stage":getattr(exc,"stage","build")}
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
        result={"status":"Rejected","code":"BuildFailed","detail":str(exc),"stage":"build"}
    print(json.dumps(result))
    sys.exit(result["status"]!="Accepted")
