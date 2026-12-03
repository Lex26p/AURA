"""Versioned local delivery of independently checked Core1/Mod/1 libraries."""
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile, TemporaryDirectory

from core1_profile import ProfileError, load_profile, read_project
from frontend import Diagnostic
from publication import canonical, destination, digest, locked

PACKAGE = "AURA.Core1.LibraryPackage/1"
LIBRARY = "AURA.Core1.LibraryProject/1"
LOCK = "AURA.Core1.LibraryLock/1"
CAP = {"id":"library-modules","version":1}
ID = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_BYTES = 16*1024*1024
MAX_PACKAGES = 64
META = ("profile","profileVersion","abi","requires","catalogs")
PIN = ("id","version","contentHash","publicID","profileID","abiID","genericID","producerID")


def check(ok, code, detail):
    if not ok:
        raise Diagnostic(code,detail,"packages","profile")


def fields(value,keys,what):
    check(isinstance(value,dict) and set(value)==set(keys),"InvalidPackage",what)


def typed(pattern,value,what):
    check(isinstance(value,str) and pattern.fullmatch(value) is not None,"InvalidPackage",what)
    return value


def strings(values,pattern,what):
    check(isinstance(values,list) and all(isinstance(x,str) and pattern.fullmatch(x) for x in values)
          and len(set(values))==len(values),"InvalidPackage",what)
    return sorted(values)


def unique(pairs):
    obj={}
    for key,value in pairs:
        check(key not in obj,"InvalidPackage","duplicate field "+key)
        obj[key]=value
    return obj


def read(path,code):
    try:
        with Path(path).open("rb") as file:
            data=file.read(MAX_BYTES+1)
        check(len(data)<=MAX_BYTES,"PackageLimit",str(path))
        return data
    except OSError as exc:
        raise Diagnostic(code,str(path),"packages","profile") from exc


def decode(data,code):
    try:
        return json.loads(data.decode("utf8"),object_pairs_hook=unique)
    except (ValueError,UnicodeError,RecursionError) as exc:
        raise Diagnostic(code,"malformed UTF-8 JSON","packages","profile") from exc


def hashed(domain,model):
    return digest(("aura:core1:"+domain+":1\0").encode()+canonical(model))


def checked_pin(pin):
    fields(pin,PIN,"dependency pin")
    typed(ID,pin["id"],"PackageID")
    typed(VERSION,pin["version"],"PackageVersion")
    for key in PIN[2:]:
        typed(HASH,pin[key],key)
    return pin


def key_path(store,package_id,version):
    typed(ID,package_id,"PackageID")
    typed(VERSION,version,"PackageVersion")
    root=Path(store).resolve()
    directory=root/package_id
    path=directory/(version+".aulib")
    check(not directory.is_symlink() and not path.is_symlink(),"InvalidPackageStore",package_id)
    return path


def replace(path,data):
    name=None
    try:
        with NamedTemporaryFile(mode="wb",dir=path.parent,delete=False) as staged:
            name=staged.name
            staged.write(data)
            staged.flush()
            os.fsync(staged.fileno())
        os.replace(name,path)
    finally:
        if name is not None:
            Path(name).unlink(missing_ok=True)


def immutable(path,data):
    path=destination(path)
    with locked(path.parent):
        if path.exists() or path.is_symlink():
            check(not path.is_symlink() and read(path,"PackageVersionConflict")==data,
                  "PackageVersionConflict",path.name)
        else:
            replace(path,data)


def body_refs(body):
    names=set()
    todo=[body]
    while todo:
        v=todo.pop()
        if isinstance(v,dict):
            for key,part in v.items():
                if key in ("function","record","sum","interface") and isinstance(part,str) and "." in part:
                    names.add(part)
                if key=="witnesses" and isinstance(part,dict):
                    names.update(w for w in part.values() if isinstance(w,str) and "." in w)
                todo.append(part)
        elif isinstance(v,list):
            todo.extend(v)
    return sorted(names)


def referenced_modules(node):
    """Qualified type, witness and call uses in CJ1; opcode spellings are unrelated."""
    return {qualified.split(".",1)[0] for qualified in body_refs(node)}


SINGULAR={"functions":"function","types":"type","interfaces":"interface","witnesses":"witness"}


def definition_id(owner,module,kind,decl):
    from flow_types import definition_id as flow_id
    return flow_id(owner,SINGULAR[kind],module+"."+decl["id"],decl.get("version",1))


def separate(modules):
    units=[]
    bodies={}
    for mod in sorted(modules,key=lambda m:m["id"]):
        unit={k:v for k,v in mod.items() if k!="functions"}
        unit["functions"]=[]
        for fn in mod["functions"]:
            q=mod["id"]+"."+fn["id"]
            check(q not in bodies,"DuplicateDefinition",q)
            body_keys=("body","locals") if "body" in fn else ("blocks","ops","ret")
            body={k:v for k,v in fn.items() if k in body_keys}
            check(bool(body),"MissingPackageBody",q)
            bodies[q]=body
            unit["functions"].append({k:v for k,v in fn.items() if k not in body})
        units.append(unit)
    return units,bodies


def project_api(owner,profile,units,bodies):
    exports={}
    generics={}
    seen=set()
    used=set()
    for mod in units:
        mid=typed(ID,mod["id"],"module")
        check(mid not in seen,"DuplicateModule",mid)
        seen.add(mid)
        for kind in ("types","interfaces","witnesses","functions"):
            for decl in mod.get(kind,[]):
                q=mid+"."+typed(ID,decl["id"],"definition")
                key=kind+"/"+q
                stable=definition_id(owner,mid,kind,decl)
                if decl.get("public",True):
                    check(key not in exports,"DuplicateDefinition",q)
                    exports[key]={"id":stable,"signature":decl}
                if kind=="functions":
                    check(q not in used and q in bodies,"MissingPackageBody",q)
                    forms=({"body","locals"},) if {"id":"structured-places","version":1} in profile["requires"] else ({"blocks"},{"ops","ret"})
                    check(not set().union(*forms).intersection(decl) and isinstance(bodies[q],dict)
                          and set(bodies[q]) in forms,"InvalidPackageBody",q)
                    used.add(q)
                    if decl.get("typeParams") or decl.get("witnessParams"):
                        generics[q]={"id":stable,"version":decl.get("version",1),
                                     "signatureHash":hashed("signature",decl),
                                     "bodyHash":hashed("generic-body",bodies[q]),
                                     "dependencies":body_refs([decl,bodies[q]])}
    check(set(bodies)==used,"UnexpectedPackageBody",sorted(set(bodies)-used))
    public={"package":owner,"profile":profile,"exports":exports}
    private_types={m["id"]+"."+t["id"] for m in units for t in m["types"] if not t.get("public",True)}
    for q,api in exports.items():
        leaked=private_types.intersection(body_refs(api["signature"]))
        check(not leaked,"PrivateTypeInPackageInterface",{"definition":q,"types":sorted(leaked)})
    return public,generics


def unit_modules(package):
    for unit in package["units"]:
        yield {**unit,"functions":[{**fn,**package["bodies"][unit["id"]+"."+fn["id"]]} for fn in unit["functions"]]}


def origins(owner,modules):
    from flow_types import digest as definition_hash
    result={}
    for mod in modules:
        for kind in ("types","functions"):
            for decl in mod[kind]:
                q=mod["id"]+"."+decl["id"]
                result[SINGULAR[kind]+":"+q]={"owner":owner,"definitionID":definition_id(owner,mod["id"],kind,decl),
                                              "bodyHash":definition_hash("read-definition",decl)}
    return result


def verify_definitions(checked,expected):
    for name,properties in expected.items():
        check(all(checked.get(name,{}).get(k)==v for k,v in properties.items()),
              "UncheckedPackageDefinition",name)


def verify_resolution(sir,receipt):
    if receipt:
        verify_definitions(sir["definitions"],receipt["checkedDefinitions"])


def admit(data,expected=None):
    if expected is not None:
        check(digest(data)==expected["contentHash"],"PackageContentMismatch",expected["id"])
    pkg=decode(data,"InvalidPackage")
    fields(pkg,("format","id","version","profile","producer","validation","requires","public","generics","units","bodies"),"package fields")
    check(pkg["format"]==PACKAGE and canonical(pkg)==data,"InvalidPackage","expected canonical "+PACKAGE)
    owner=typed(ID,pkg["id"],"PackageID")
    typed(VERSION,pkg["version"],"PackageVersion")
    profile=pkg["profile"]
    fields(profile,META,"profile contract")
    try:
        load_profile({"format":"AURA.Core1.CJ1/1","project":{**profile,"id":owner,"entry":"check.run"},"modules":[]})
    except ProfileError as exc:
        raise Diagnostic("PackageProfileMismatch",{"package":owner,"reason":exc.code},"packages","profile") from exc
    check(CAP in profile["requires"],"PackageProfileMismatch",owner)
    check(isinstance(pkg["units"],list) and pkg["units"] and isinstance(pkg["bodies"],dict),"InvalidPackage",owner)
    for unit in pkg["units"]:
        check(isinstance(unit,dict) and {"id","types","functions"}<=unit.keys()<=
              {"id","types","functions","interfaces","witnesses","imports"} and
              all(isinstance(value,list) for key,value in unit.items() if key!="id"),
              "InvalidPackage","module unit must supply typed declarations and functions")
    check(isinstance(pkg["requires"],list),"InvalidPackage","dependency pins")
    for pin in pkg["requires"]:
        checked_pin(pin)
    req=[row["id"] for row in pkg["requires"]]
    check(req==sorted(set(req)) and owner not in req,"PackageDependencyConflict",owner)
    try:
        public,generics=project_api(owner,profile,pkg["units"],pkg["bodies"])
    except (KeyError,TypeError,AttributeError) as exc:
        raise Diagnostic("InvalidPackage",owner,"packages","profile") from exc
    if {"id":"structured-places","version":1} in profile["requires"]:
        check(isinstance(pkg["validation"],dict) and isinstance(pkg["validation"].get("contracts"),dict),
              "PackageValidationMismatch","missing public system contracts")
        public["contracts"]=pkg["validation"]["contracts"]
    check(public==pkg["public"],"PackageInterfaceMismatch",owner)
    check(generics==pkg["generics"],"PackageGenericBodyMismatch",owner)
    producer=pkg["producer"]
    fields(producer,("compilerVersion","buildID","artifactHash","packagerHash"),"producer identity")
    for name in ("buildID","artifactHash","packagerHash"):
        typed(HASH,producer[name],"producer "+name)
    validation=pkg["validation"]
    structured={"id":"structured-places","version":1} in profile["requires"]
    validation_keys=("buildID","planHash","artifactHash","libraryHash","checkedDefinitions")
    fields(validation,(*validation_keys,"contracts") if structured else validation_keys,"validation")
    for k in ("buildID","planHash","artifactHash","libraryHash"):
        typed(HASH,validation[k],k)
    check(validation["libraryHash"]==hashed("library-input",[owner,profile,pkg["units"],pkg["bodies"],pkg["requires"]]),
          "PackageValidationMismatch",owner)
    check(validation["checkedDefinitions"]==origins(owner,unit_modules(pkg)),
          "PackageValidationMismatch","definition receipt: "+owner)
    pin={"id":owner,"version":pkg["version"],"contentHash":digest(data),"publicID":hashed("public-interface",public),
         "profileID":hashed("library-profile",profile),"abiID":hashed("library-abi",profile["abi"]),
         "genericID":hashed("generic-index",generics),"producerID":producer["buildID"]}
    if expected is not None:
        check(pin==expected,"PackageContractMismatch",owner)
    return pkg,pin


def installed(store,package_id,version,expected=None):
    return admit(read(key_path(store,package_id,version),"PackageMissing"),expected)


def graph(store,roots,reader=installed):
    packages={}
    pins={}
    active=set()
    def visit(pin):
        checked_pin(pin)
        owner=pin["id"]
        check(owner not in active,"PackageDependencyCycle",owner)
        if owner in pins:
            check(pins[owner]==pin,"PackageDependencyConflict",owner)
            return
        check(len(pins)<MAX_PACKAGES,"PackageLimit","dependency closure")
        pkg,verified=reader(store,owner,pin["version"],pin)
        active.add(owner)
        pins[owner]=verified
        packages[owner]=pkg
        for dep in pkg["requires"]:
            visit(dep)
        active.remove(owner)
    for pin in roots:
        visit(pin)
    return packages,pins


def load_lock(data,store,reader=installed):
    doc=decode(data,"InvalidPackageLock")
    fields(doc,("format","roots","packages"),"lockfile")
    check(doc["format"]==LOCK and isinstance(doc["packages"],dict) and canonical(doc)==data,
          "InvalidPackageLock","expected canonical "+LOCK)
    roots=strings(doc["roots"],ID,"lock roots")
    check(roots and roots==doc["roots"] and all(k in doc["packages"] for k in roots),"InvalidPackageLock","roots")
    for owner,pin in doc["packages"].items():
        check(checked_pin(pin)["id"]==owner,"InvalidPackageLock",owner)
    packages,pins=graph(store,[doc["packages"][k] for k in roots],reader)
    check(pins==doc["packages"],"PackageLockClosure","transitive pins differ")
    return doc,packages


def make_lock(roots,store,output,update=False):
    selected={}
    for ref in roots:
        owner,separator,version=ref.partition("@")
        check(separator and owner not in selected,"InvalidPackageLock",ref)
        _,selected[owner]=installed(store,owner,version)
    check(selected,"InvalidPackageLock","no roots")
    _,pins=graph(store,selected.values())
    doc={"format":LOCK,"roots":sorted(selected),"packages":pins}
    data=canonical(doc)
    output=destination(output)
    with locked(output.parent):
        check(not output.is_symlink(),"OutputConflict",output.name)
        if output.exists():
            old,_=load_lock(read(output,"InvalidPackageLock"),store)
            if old!=doc:
                check(update,"PackageUpdateRequired",output.name)
                for owner in sorted(old["packages"].keys() & pins.keys()):
                    check(old["packages"][owner]["publicID"]==pins[owner]["publicID"],
                          "PackagePublicIncompatible",owner)
        replace(output,data)
    return doc


def resolve(model,lock_path,store):
    check((lock_path is None)==(store is None),"InvalidPackageLock","both lockfile and store required")
    if lock_path is None:
        return model,None
    project=model["project"]
    check(CAP in project["requires"],"MissingCapability","library-modules/1")
    lock,packages=load_lock(read(lock_path,"InvalidPackageLock"),store)
    return merge(model,lock,packages)


def merge(model,lock,packages):
    project=model["project"]
    owners={}
    merged=list(model["modules"])
    local={m["id"] for m in merged}
    all_caps={x["id"]:x["version"] for x in project["requires"]}
    for owner,pkg in sorted(packages.items()):
        profile=pkg["profile"]
        package_caps={item["id"] for item in profile["requires"]}
        check(("structured-places" in package_caps)==("structured-places" in all_caps),
              "PackageProfileMismatch",{"package":owner,"reason":"incompatible body profile"})
        if "generic-ownership" in package_caps:
            check(("resource-results" in package_caps)==("resource-results" in all_caps),
                  "PackageProfileMismatch",{"package":owner,"reason":"ownership handle and cleanup ABI"})
        check(all(profile[k]==project[k] for k in ("profile","profileVersion","abi")) and
              all(all_caps.get(x["id"])==x["version"] for x in profile["requires"]) and
              all(project["catalogs"].get(k)==v for k,v in profile["catalogs"].items()),"PackageProfileMismatch",owner)
        for mod in unit_modules(pkg):
            mid=mod["id"]
            check(mid not in local and mid not in owners,"PackageModuleConflict",mid)
            owners[mid]=owner
            merged.append(mod)
    for mod in merged:
        owner=owners.get(mod["id"])
        allowed=set(lock["roots"]) if owner is None else {x["id"] for x in packages[owner]["requires"]}|{owner}
        targets=set(mod.get("imports",[]))|set(referenced_modules(mod))
        for imported in sorted(targets):
            check((owner is None and imported in local) or owners.get(imported) in allowed,
                  "UndeclaredPackageDependency",{"module":mod["id"],"import":imported})
    receipt={"format":"AURA.Core1.LibraryResolution/1","clientSourceHash":digest(canonical(model)),
             "lockDigest":digest(canonical(lock)),"roots":lock["roots"],"packages":lock["packages"],
             "moduleOwners":owners,"genericBodies":{k:p["generics"] for k,p in sorted(packages.items())},
             "checkedDefinitions":{q:v for p in packages.values() for q,v in p["validation"]["checkedDefinitions"].items()}}
    return {**model,"modules":merged},receipt


def library_build(args,build_program,pin_compiler):
    descriptor=decode(read(args.source,"LibrarySourceMissing"),"InvalidLibraryProject")
    fields(descriptor,("format","id","version","source","modules","dependencies"),"library project")
    owner=typed(ID,descriptor["id"],"PackageID")
    version=typed(VERSION,descriptor["version"],"PackageVersion")
    mids=strings(descriptor["modules"],ID,"delivered modules")
    dependencies=strings(descriptor["dependencies"],ID,"direct package dependencies")
    check(descriptor["format"]==LIBRARY and mids,"InvalidLibraryProject",owner)
    src=descriptor["source"]
    check(isinstance(src,str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,127}\.cj1",src),
          "InvalidLibraryProject","expected sibling CJ1 source")
    source,profile_name=read_project(args.source.parent/src)
    project=source["project"]
    check(profile_name=="Core1" and project["id"]==owner and CAP in project["requires"],
          "PackageProfileMismatch","library ID and library profile required")
    structured={"id":"structured-places","version":1} in project["requires"]
    if structured:
        from structured_build import resolve as local_modules
        path=args.source.parent/src
        source,_=local_modules(source,path.parent,path.stat().st_size)
    modules=[m for m in source["modules"] if m["id"] in mids]
    check(sorted(m["id"] for m in modules)==mids,"UnknownPackageModule",owner)
    if structured:
        from system_modules import prepare,contracts
        merged,delivery=prepare(source,args.lock,args.package_store)
        resolution=delivery["identity"]["resolution"]
    else:
        merged,resolution=resolve(source,args.lock,args.package_store)
    check(dependencies==(resolution["roots"] if resolution else []),"PackageDependencyConflict",dependencies)
    check(owner not in (resolution or {}).get("packages",{}),"PackageDependencyCycle",owner)
    external=(resolution or {}).get("moduleOwners",{})
    for mod in modules:
        for mid in sorted(set(mod.get("imports",[]))|set(referenced_modules(mod))):
            check(mid in mids or external.get(mid) in dependencies,"UndeclaredPackageDependency",
                  {"module":mod["id"],"import":mid})
    _,compiler=pin_compiler(args.compiler,merged)
    output=destination(args.output)
    with TemporaryDirectory(prefix=".library-",dir=output.parent) as tmp:
        work=Path(tmp)
        exe=work/"checked"
        if structured:
            from structured_build import resolve as local_modules
            raw=read(path,"LibrarySourceMissing")
            (work/"source.cj1").write_bytes(raw)
            _,pins=local_modules(decode(raw,"InvalidLibraryProject"),path.parent,len(raw))
            result=build_program(merged,exe,args.compiler,work,library_receipt=delivery,
                                 source_files={"project":digest(raw),**pins},source_path=path)
        else:
            result=build_program(merged,exe,args.compiler,work,library_receipt=resolution)
        check(result["status"]=="Accepted","LibraryValidationFailed",result)
        manifest=decode(read(Path(str(exe)+".manifest.json"),"LibraryValidationFailed"),"LibraryValidationFailed")
        plan_name="semantic-plan.json" if structured else "module.sir"
        sir_raw=read(Path(str(exe)+".build")/plan_name,"LibraryValidationFailed")
        sir=decode(sir_raw,"LibraryValidationFailed")
        check(digest(sir_raw)==manifest["intermediates"][plan_name] and
              manifest["compiler"]["buildID"]==compiler["buildID"] and result["artifactHash"]==manifest["artifactHash"],
              "PackageValidationMismatch","independent producer evidence")
        evidence=origins(owner,modules)
        if structured:
            checked_contracts=contracts(sir,delivery["identity"],set(mids))
            verify_definitions(delivery["identity"]["definitions"],evidence)
        else:
            verify_definitions(sir["definitions"],evidence)
    profile={k:project[k] for k in META}
    profile["requires"]=sorted(project["requires"],key=lambda row:row["id"])
    units,bodies=separate(modules)
    requires=[resolution["packages"][k] for k in dependencies]
    public,generics=project_api(owner,profile,units,bodies)
    validation={"buildID":manifest["buildID"],"planHash":digest(sir_raw),"artifactHash":result["artifactHash"],
                "checkedDefinitions":evidence,
                "libraryHash":hashed("library-input",[owner,profile,units,bodies,requires])}
    if structured:
        validation["contracts"]=checked_contracts
        public["contracts"]=checked_contracts
    bundle={"format":PACKAGE,"id":owner,"version":version,"profile":profile,
            "producer":{**{k:compiler[k] for k in ("compilerVersion","buildID","artifactHash")},
                        "packagerHash":digest(Path(__file__).read_bytes())},
            "validation":validation,"requires":requires,"public":public,"generics":generics,"units":units,"bodies":bodies}
    raw=canonical(bundle)
    _,pin=admit(raw)
    immutable(output,raw)
    return {"status":"Accepted","published":True,"package":pin,"validation":validation}


def add_commands(subparsers,default_compiler):
    commands=subparsers.add_parser("package").add_subparsers(dest="package_command",required=True)
    build=commands.add_parser("build",help="check and seal a library from its independent project")
    build.add_argument("source",type=Path)
    build.add_argument("--compiler",type=Path,default=default_compiler)
    build.add_argument("--output",type=Path,required=True)
    build.add_argument("--lock",type=Path)
    build.add_argument("--package-store","--store",type=Path)
    install=commands.add_parser("install",help="install one immutable local release")
    install.add_argument("source",type=Path)
    install.add_argument("--store",type=Path,required=True)
    lock=commands.add_parser("lock",help="pin exact roots and their transitive closure")
    lock.add_argument("--root",dest="roots",action="append",required=True,metavar="ID@VERSION")
    lock.add_argument("--store",type=Path,required=True)
    lock.add_argument("--output",type=Path,required=True)
    lock.add_argument("--update",action="store_true")


def dispatch(args,build_program,pin_compiler):
    if args.package_command=="build":
        return library_build(args,build_program,pin_compiler)
    if args.package_command=="install":
        raw=read(args.source,"PackageMissing")
        _,pin=admit(raw)
        immutable(key_path(args.store,pin["id"],pin["version"]),raw)
        return {"status":"Accepted","published":True,"package":pin}
    doc=make_lock(args.roots,args.store,args.output,args.update)
    return {"status":"Accepted","published":True,"lockHash":digest(canonical(doc)),"roots":doc["roots"]}
