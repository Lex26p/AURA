"""Replay observed declaration, layout and specialization dependencies of Core1 admission."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from ai_common import Fault, identity, require
from cli import DEFAULT, HERE, ROOT, install_producer, pinned_compiler
from flow_wire import FlowPolicy
from frontend import Diagnostic
from publication import canonical, digest, file_hash
from structured_semantic import Analysis, demand


FORMAT = "AURA.AI.SemanticCache/1"
CURRENT_COMPONENT = object()


def native(model, compiler):
    path=Path(compiler or DEFAULT)
    if compiler is None and not path.exists():
        install_producer(path)
    return pinned_compiler(path,model)[0]


def environment(model,image,*,component=CURRENT_COMPONENT):
    # The whole semantic implementation is an explicit compiler boundary. New
    # declarations, budgets and features are considered separately below.
    sources=[p for p in HERE.glob("*.py") if not p.name.startswith("ai_")]
    sources.extend((Path(__file__),HERE/"ai_common.py",ROOT/"tools/core1_profile.py",ROOT/"schemas/core1.json",
                    ROOT/"manifests/core1-profile.json",ROOT/"evidence/core1/r16-build-manifest.json"))
    sources.extend(ROOT/"catalog"/(name+".json") for name in model["project"]["catalogs"])
    budgets={name:os.environ.get(name) for name in ("AURA_MAX_SPECIALIZATIONS","AURA_MAX_PROJECT_BYTES")}
    inputs={"sources":{p.name:file_hash(p) for p in sources},"flow":file_hash(image),
            "python":file_hash(sys.executable),"budgets":budgets}
    if component is CURRENT_COMPONENT:
        from sh2_control import configured_identity
        component=configured_identity()
    if component is not None:
        inputs["sh2Control"]=component
    return identity("semantic-environment",inputs)


def cache_seal(cache):
    return identity("semantic-cache",{k:v for k,v in cache.items() if k!="seal"})


def check_cache(cache,expected):
    require(isinstance(cache,dict) and cache.get("format")==FORMAT and isinstance(expected,str)
            and cache.get("seal")==expected and cache_seal(cache)==expected,
            "ValidationFailed","semantic cache has changed",reason="StaleCache",expected=expected)


class ReadFields(dict):
    """Distinguish a signature observation from a checker reading a callee body."""
    def __init__(self, source, seen):
        super().__init__(source)
        self.seen=seen

    def __getitem__(self,key):
        self.seen.add(key)
        return super().__getitem__(key)

    def get(self,key,default=None):
        self.seen.add(key)
        return super().get(key,default)


class CachedAnalysis(Analysis):
    def __init__(self,model,image,entries):
        self.frames=[]
        self.previous=entries
        self.entries={}
        self.reused=[]
        self.analyzed=[]
        super().__init__(model,FlowPolicy(image))
        self.requests={tuple_key(r["request"]):instance for instance,r in entries.items()}
        self.known={}
        self.source_pins={name:identity("definition-source",[owner,decl]) for name,(owner,decl) in self.funcs.items()}

    def function(self,ident):
        f=super().function(ident)
        if not self.frames:
            return f
        reads=self.frames[-1]["reads"].setdefault(ident,set())
        return ReadFields(f,reads)

    def layout(self,t,active=()):
        result=super().layout(t,active)
        if self.frames:
            self.frames[-1]["types"][t]=None
        return result

    def dependency_pin(self,reads,types):
        functions={}
        for name,fields in reads.items():
            if name not in self.funcs:
                return None
            owner,f=self.funcs[name]
            functions[name]=[owner,{field:f.get(field) for field in fields}]
        pending=[t for typ in types for t in re.findall(r"[A-Za-z][A-Za-z0-9_]*",typ)]
        decls={}
        while pending:
            t=pending.pop()
            if t in decls or t not in self.decls:
                continue
            decl=self.decls[t]
            decls[t]=[self.type_origins.get(t),decl]
            for _,child in decl.get("fields",decl.get("variants",[])):
                pending.extend(re.findall(r"[A-Za-z][A-Za-z0-9_]*",child))
        return identity("semantic-dependencies",[functions,decls])

    def instance(self,ident,types,witnesses):
        # Keep R16 in charge of diagnostics for malformed, unhashable CJ1
        # operands. Such requests cannot denote a cacheable specialization.
        if not isinstance(ident,str) or any(not isinstance(v,str) for v in [*types,*witnesses]):
            return super().instance(ident,types,witnesses)
        request=[ident,types,witnesses]
        key=tuple_key(request)
        if self.frames:
            parent=self.frames[-1]
            if key not in parent["calls"]:
                parent["calls"][key]=request
            # Calling a changed private implementation is valid if the
            # callee still accepts the exact types, witnesses and loan basis.
            fields=parent["reads"].setdefault(ident,set())
            fields.update(("params","result","typeParams","witnessParams","borrows"))
        instance=self.known.get(key,self.requests.get(key,ident if not types and not witnesses else None))
        if instance in self.products or instance in self.working:
            # Its admission is already covered by the original call frame.
            self.frames.append({"reads":{},"types":{},"calls":{}})
            try:
                return super().instance(ident,types,witnesses)
            finally:
                self.frames.pop()
        row=self.previous.get(instance)
        if (row is not None and self.source_pins.get(ident)==row["source"] and
                self.dependency_pin(row["reads"],row["types"])==row["dependencies"]):
            # Let R16 assign the specialization identity and validate the
            # exact arity, witness signature and budget even on a cache hit.
            demand(self.data_model or len(self.working)<96,"SpecializationDepth",ident)
            self.working.add(instance)
            self.frames.append({"reads":{},"types":{},"calls":{}})
            try:
                result=super().instance(ident,types,witnesses)
                require(result[0]==instance,"ValidationFailed","specialization identity",reason="StaleCache")
                for t in row["types"]:
                    self.layout(t)
                for call in row["calls"]:
                    self.instance(*call)
                self.products[instance]=deepcopy(row["product"])
            finally:
                self.frames.pop()
                self.working.remove(instance)
            self.reused.append(instance)
            self.entries[instance]=row
        else:
            observed={"reads":{},"types":{},"calls":{}}
            self.frames.append(observed)
            try:
                result=super().instance(ident,types,witnesses)
            finally:
                self.frames.pop()
            instance=result[0]
            if instance in self.products and instance not in self.entries:
                read={k:sorted(v) for k,v in observed["reads"].items()}
                types_read=list(observed["types"])
                self.entries[instance]={"request":request,"source":self.source_pins[ident],"reads":read,
                    "types":types_read,"calls":list(observed["calls"].values()),
                    "dependencies":self.dependency_pin(read,types_read),"product":deepcopy(self.products[instance])}
                self.analyzed.append(instance)
        self.known[key]=instance
        return result


def tuple_key(request):
    return (request[0],tuple(request[1]),tuple(request[2]))


def analyze(model,*,cache=None,expected_cache=None,compiler=None):
    image=native(model,compiler)
    from sh2_control import configured_identity
    component=configured_identity()
    env=environment(model,image,component=component)
    if cache is not None or expected_cache is not None:
        check_cache(cache,expected_cache)
        require(env==cache["environment"],"ValidationFailed","compiler or admission settings changed",
                reason="StaleCache",expected=cache["environment"],actual=env)
    # Global authority declarations influence lookup and target operations.
    # User type layouts and function signatures use tracked reads per instance.
    scope=identity("admission-context",[model["project"],
            [[m["id"],{k:v for k,v in m.items() if k not in ("id","types","functions")}]
             for m in model["modules"] if set(m)-{"id","types","functions"}]])
    previous=cache["entries"] if cache else {}
    a=CachedAnalysis(model,image,previous if cache and cache["context"]==scope else {})
    plan=a.run()
    current={"format":FORMAT,"source":digest(canonical(model)),"plan":digest(canonical(plan)),
             "environment":env,"context":scope,"entries":a.entries}
    if component is not None:
        current["sh2Control"]=component
    current["seal"]=cache_seal(current)
    removed=sorted(previous.keys()-a.entries.keys())
    specializations=set(plan["specializations"])
    stats={"analyzed":a.analyzed,"reused":a.reused,"removed":removed,
           "invalidated":sorted((set(a.analyzed)&previous.keys())|set(removed)),
           "specializations":{"analyzed":sorted(specializations.intersection(a.analyzed)),
                              "reused":sorted(specializations.intersection(a.reused)),
                              "removed":[name for name in removed if previous[name]["request"][1:]!=[[],[]]]},
           "globalChecks":["declarations","layouts","signatures","call-effects","worker-affinity","export-ABI"]}
    return plan,current,stats


def run_json(args,code,request=None):
    try:
        proc=subprocess.run(args,input=canonical(request) if request is not None else None,capture_output=True)
        result=json.loads(proc.stdout)
    except (OSError,ValueError) as exc:
        raise Fault(code,"compiler failed to return its receipt",reason=str(exc)) from exc
    if proc.returncode or result.get("status")!="Accepted":
        if result.get("code")=="ValidationFailed":
            raise Fault("ValidationFailed",result["detail"],**result.get("context",{}))
        raise Fault(code,result,reason="CompilerRejected")
    return result


def compare_reference(source,product,work,options):
    reference=work/"reference"
    full=run_json(["sh",ROOT/"aura","build",source,"--output",reference,*options],"BuildFailed")
    expected,actual=reference.read_bytes(),product.read_bytes()
    require(digest(expected)==full["artifactHash"],"VerificationFailed","full build image changed",
            reason="ReferenceIdentity",expected=full["artifactHash"],actual=digest(expected))
    require(actual==expected,"VerificationFailed",
            "incremental and full ELF differ",reason="IncrementalMismatch",
            expected=digest(expected),actual=digest(actual))
    return {"fullBuildID":full["buildID"],"elf":full["artifactHash"],"identical":True}


def build(source,output,*,plan,cache,expected_cache,previous=None,compiler=None,provider=None,
          compare=False,previous_id=None):
    from consistency_gate import publish_verified
    check_cache(cache,expected_cache)
    from sh2_control import configured_identity
    if cache.get("sh2Control") != configured_identity():
        from ai_workspace import read_sources
        _,model,_=read_sources(Path(source))
        fresh,cache,_=analyze(model,compiler=compiler)
        require(fresh==plan,"ValidationFailed","changed producer returned a different plan",reason="StaleSemanticPlan")
        expected_cache=cache["seal"]
        previous=None
        previous_id=None
    require(digest(canonical(plan))==cache["plan"],"ValidationFailed",
            "semantic plan differs from admission",reason="StaleSemanticPlan",expected=cache["plan"])
    source=Path(source).absolute()
    output=Path(output).absolute()
    output.parent.mkdir(parents=True,exist_ok=True)
    compiler=Path(compiler or DEFAULT).absolute()
    provider=Path(provider).absolute() if provider else None
    options=["--compiler",compiler]
    if provider:
        options.extend(["--ffi-provider",provider])
    # No output becomes current until both the unmodified R16 verifier and any
    # requested reference comparison have accepted the complete candidate.
    with TemporaryDirectory(prefix=".ai-native-",dir=output.parent) as tmp:
        work=Path(tmp)
        product=work/"candidate"
        request={"compiler":str(compiler),"source":str(source),"output":str(product),
                 "provider":str(provider) if provider else None,"plan":plan,"planHash":cache["plan"],
                 "sourceHash":cache["source"],"environment":cache["environment"],
                 "previous":str(Path(previous).absolute()) if previous else None,"previousID":previous_id}
        built=run_json([sys.executable,"-B",HERE/"ai_object_worker.py"],"BuildFailed",request)
        verified=run_json(["sh",ROOT/"aura","verify",product,"--source",source,"--build-id",built["buildID"],
                           *options],"VerificationFailed")
        reference=compare_reference(source,product,work,options) if compare else None
        bundle=product.resolve().parent
        manifest=json.loads((bundle/"manifest.json").read_bytes())
        artifacts={name:bundle/"ir"/name for name in manifest["intermediates"]}
        try:
            published=publish_verified(output,bundle/"image",manifest,artifacts,source,compiler,provider)
        except Diagnostic as exc:
            raise Fault("BuildFailed",exc.detail,reason=exc.code) from exc
        return {**published,"verified":verified,"incremental":{"objects":built["objects"],
                "reference":reference,"plan":cache["plan"],"cache":expected_cache}}
