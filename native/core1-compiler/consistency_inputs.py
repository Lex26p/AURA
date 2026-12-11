"""Pin structured-build inputs before admission and resolve the same identities at verification."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

from frontend import Diagnostic
from publication import canonical, digest, file_hash


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASELINE = "805ad02e1814b74046586d25bca7bccd0283cfb0"
RELEASE = "sha256:71098853f84335ce04136c11142e58e02969ea4222b30528538f8d2218770a2e"
RECEIPT = ROOT/"evidence/core1/r15-build-manifest.json"


def ensure(condition, code, item, expected=None, actual=None):
    if not condition:
        error = Diagnostic(code, {"expected":expected,"actual":actual}, "consistency", "semantic")
        error.context = {"definition":str(item), "operation":"verify-identity", "reason":code}
        raise error


def match(path, pin, code):
    try:
        actual = file_hash(path)
    except OSError:
        actual = "unavailable"
    ensure(actual == pin, code, path, pin, actual)


def module_path(project_path, row):
    from data_profile import pinned_source
    if "example" in row:
        path, key, _ = pinned_source(row, ROOT)
        return key, path
    key = row["source"]
    path = project_path.resolve().parent/key
    ensure(Path(key).name == key and path.resolve().parent == project_path.resolve().parent,
           "SourceIdentity", key)
    return key, path


def capture(project, resolved, origin, work, *, captured=None):
    """Project and external-module snapshots must match the bytes admitted by resolve()."""
    original = (work/"source.cj1").read_bytes() if project else canonical(resolved)
    raw = json.loads(original)
    parts = {}
    def add(key, name, data):
        ensure(digest(data) == origin[key], "SourceIdentity", key, origin[key], digest(data))
        part = work/name
        part.write_bytes(data)
        parts[name] = part
    if project is None:
        origin["project"] = digest(original)
    add("project", "input-project.cj1", original)
    for i,row in enumerate(raw["modules"]):
        if "source" in row or "example" in row:
            key,path = module_path(project,row)
            data = captured[key] if captured is not None and key in captured else path.read_bytes()
            add(key, f"input-module-{i}.cj1", data)
    return parts


def verify_sources(project, artifacts, manifest):
    origin = manifest["sourceFiles"]
    if project is not None:
        match(project,origin["project"],"SourceIdentity")
    parts = json.loads(artifacts["input-project.cj1"].read_bytes())
    found = {"project"}
    match(artifacts["input-project.cj1"], origin["project"], "SourceIdentity")
    modules = []
    for i,row in enumerate(parts["modules"]):
        if "source" in row or "example" in row:
            key = "examples/"+row["example"] if "example" in row else row["source"]
            ensure(key in origin,"SourceIdentity",key)
            if project is not None:
                _,path = module_path(project,row)
                match(path,origin[key],"SourceIdentity")
            part = artifacts[f"input-module-{i}.cj1"]
            match(part,origin[key],"SourceIdentity")
            if "example" in row:
                ensure(origin[key] == "sha256:"+row["sha256"],"SourceIdentity",key)
            modules.append(json.loads(part.read_bytes()))
            found.add(key)
        else:
            modules.append(row)
    resolved = {**parts,"modules":modules}
    if {"id":"library-modules","version":1} in parts["project"]["requires"]:
        from system_modules import replay
        resolved=replay(resolved,artifacts)
    ensure(found == set(origin) and digest(canonical(resolved))==manifest["sourceHash"],
           "SourceIdentity", "resolved.cj1")
    return resolved


def names_under(root):
    return {p.resolve() for p in root.glob("*.py")}


def repo_hosts():
    result = {ROOT/"aura", ROOT/"manifests/core1-profile.json", ROOT/"tools/core1_profile.py"}
    for m in sys.modules.copy().values():
        f = getattr(m,"__file__",None)
        if f:
            p = Path(f).resolve()
            if p.is_relative_to(ROOT) and p.suffix == ".py":
                result.add(p)
    return result


def tool_paths():
    paths = {name:Path(shutil.which(name)).resolve(strict=True) for name in ("as","cc","ld","nm","objdump","readelf")}
    paths["python"] = Path(sys.executable).resolve(strict=True)
    for executable in ("cc1","collect2"):
        target = subprocess.check_output([paths["cc"],"-print-prog-name="+executable],text=True).strip()
        paths[executable] = Path(target).resolve(strict=True)
    return paths


def library_path(cc, name):
    ensure(Path(name).name==name and name not in ("",".",".."),"RuntimeIdentity",name)
    path = Path(subprocess.check_output([cc,"-print-file-name="+name],text=True).strip())
    ensure(path.is_absolute() and path.is_file(),"RuntimeIdentity",name)
    return path


def initial_environment(model, image, provider):
    # Late imports and platform selection are conditional. Retain initial hashes
    # for candidates; only dependencies actually used enter the published graph.
    candidates = repo_hosts() | names_under(HERE) | names_under(ROOT/"archive/core0-rc1/w5")
    candidates.update((HERE/"allocation.ld", RECEIPT, ROOT/"schemas/core1.json"))
    candidates.update(ROOT/f"evidence/core1/r{i}-build-manifest.json" for i in range(10,15))
    candidates.update((ROOT/"runtime").glob("*.c"))
    candidates.update((ROOT/"runtime").glob("*.h"))
    candidates.update(ROOT/"catalog"/(name+".json") for name in model["project"]["catalogs"])
    native = file_hash(image)
    paths = tool_paths()
    tools = {n:file_hash(p) for n,p in paths.items()}
    libs = {}
    if any(v["id"]=="execution-model" for v in model["project"]["requires"]):
        for name in ("libc.a","libpthread.a","libgcc.a","libgcc_eh.a","crt1.o","crti.o","crtn.o","crtbeginT.o","crtend.o"):
            libs[name]=file_hash(library_path(paths["cc"],name))
    external = {}
    if provider:
        try:
            declaration=Path(provider).resolve(strict=True)
            data=declaration.read_bytes()
            obj=json.loads(data)["object"]
            if not isinstance(obj,str) or Path(obj).name!=obj or not obj.endswith(".o"):
                raise ValueError("invalid provider object name")
            path=(declaration.parent/obj).resolve(strict=True)
            if path.parent!=declaration.parent:
                raise ValueError("provider object outside declaration directory")
            external={"declaration":digest(data),"provider":file_hash(path)}
        except (OSError,TypeError,ValueError,KeyError) as exc:
            raise Diagnostic("IncompatibleForeignABI",str(exc),"link","semantic") from exc
    return {"repo":{p.relative_to(ROOT).as_posix():file_hash(p) for p in sorted(candidates)},
            "native":native,"tools":tools,"libraries":libs,"external":external}


def used_environment(initial, model, image, link, provider):
    paths = repo_hosts() | {RECEIPT,ROOT/"schemas/core1.json"}
    capabilities={item["id"] for item in model["project"]["requires"]}
    for release,feature in ((10,"structured-places"),(11,"data-model"),(12,"memory-regions"),
                            (13,"system-machine"),(14,"execution-model")):
        if feature in capabilities:
            paths.add(ROOT/f"evidence/core1/r{release}-build-manifest.json")
    paths.update(ROOT/"catalog"/(k+".json") for k in model["project"]["catalogs"])
    for name,pin in link["sources"].items():
        matches=[d/name for d in (HERE,ROOT/"runtime") if (d/name).is_file()]
        ensure(len(matches)==1,"RuntimeIdentity",name)
        match(matches[0],pin,"RuntimeIdentity")
        paths.add(matches[0])
    keys=[p.relative_to(ROOT).as_posix() for p in paths]
    ensure(set(keys)<=initial["repo"].keys(),"CompilerIdentity","unsealed compiler dependency",
           actual=sorted(set(keys)-initial["repo"].keys()))
    used = {**initial,"repo":{k:initial["repo"][k] for k in sorted(keys)}}
    ensure(initial["libraries"]==link.get("hostedInputs",{}),"RuntimeIdentity","hosted inputs",
           initial["libraries"],link.get("hostedInputs",{}))
    for name,item in link["tools"].items():
        ensure(initial["tools"][name]==item["hash"],"CompilerIdentity",name)
    for name,pin in initial["external"].items():
        ensure(link.get(name)==pin,"RuntimeIdentity",name)
    verify_environment(used,image,provider)
    return used


def verify_environment(used, image, provider):
    for key,pin in used["repo"].items():
        p=(ROOT/key).resolve()
        ensure(p.is_relative_to(ROOT) and not Path(key).is_absolute(),"CompilerIdentity",key)
        code="RuntimeIdentity" if key.startswith("runtime/") else "CompilerIdentity"
        match(p,pin,code)
    match(RECEIPT,RELEASE,"CompilerIdentity")
    match(image,used["native"],"CompilerIdentity")
    tools=tool_paths()
    ensure(set(tools)==set(used["tools"]),"CompilerIdentity","toolchain")
    for key,path in tools.items():
        match(path,used["tools"][key],"CompilerIdentity")
    for key,pin in used["libraries"].items():
        match(library_path(tools["cc"],key),pin,"RuntimeIdentity")
    if used["external"]:
        ensure(provider is not None,"RuntimeIdentity","missing owner provider")
        match(provider,used["external"]["declaration"],"RuntimeIdentity")
        name=json.loads(Path(provider).read_bytes())["object"]
        ensure(Path(name).name==name,"RuntimeIdentity",name)
        match(Path(provider).resolve().parent/name,used["external"]["provider"],"RuntimeIdentity")
