"""Resolve Mod/1 identities before the normal structured Core1 admission and emission."""
from copy import deepcopy
import json
import re

import module_package as packages
from frontend import Diagnostic, array, name, qualified
from publication import canonical

check=packages.check
TYPE_TOKEN=re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)?")


def bind(model,resolution):
    from ai_index import source_ops
    from ai_graph import TYPE_SELECTOR
    source=deepcopy(model)
    owner=model["project"]["id"]
    owners=(resolution or {}).get("moduleOwners",{})
    modules={}
    definitions={}
    symbols={}
    for module in source["modules"]:
        mid=name(module["id"])
        check(mid not in modules,"DuplicateModule",mid)
        modules[mid]=module
        definitions.update(packages.origins(owners.get(mid,owner),[module]))
    for module in modules.values():
        mid=module["id"]
        for kind in ("types","functions"):
            for decl in module[kind]:
                local=name(decl["id"])
                q=mid+"."+local
                record=definitions[packages.SINGULAR[kind]+":"+q]
                symbol="M"+record["definitionID"][7:54]
                check(symbol not in symbols,"DuplicateDefinition",q)
                symbols[symbol]=q
                public=decl.get("public",True)
                version=decl.get("version",1)
                check(type(public) is bool and type(version) is int and version>0,"InvalidModuleDefinition",q)
                record.update(symbol=symbol,public=public,module=mid,kind=packages.SINGULAR[kind])
    entry=qualified(source["project"]["entry"])
    check("function:"+entry in definitions,"UnknownFunction",entry)
    entry_module=entry.split(".")[0]
    check(entry_module not in owners,"PackageEntryPoint",entry)
    source["project"]["entry"]=entry_module+"."+definitions["function:"+entry]["symbol"]
    for mid,module in modules.items():
        imported=set(packages.strings(module.pop("imports",[]),packages.ID,"module imports"))
        check(mid not in imported and imported<=modules.keys(),"UnknownModule",sorted(imported-modules.keys()))
        def lookup(kind,spelling,public_signature=False):
            q=spelling if "." in spelling else mid+"."+spelling
            target=definitions.get(kind+":"+q)
            if target is None and kind=="type" and "." not in spelling and spelling not in symbols:
                return spelling
            check(target is not None,"UnknownDefinition",q)
            remote=target["module"]!=mid
            check(not remote or target["module"] in imported,"UndeclaredModuleImport",q)
            check(not remote or target["public"],"PrivateDefinition",q)
            check(not public_signature or target["public"],"PrivateTypeInPackageInterface",q)
            return target["symbol"]
        def typ(text,formals=(),public=False):
            check(isinstance(text,str),"InvalidModuleType",text)
            return TYPE_TOKEN.sub(lambda m:m[0] if m[0] in formals else lookup("type",m[0],public),text)
        for decl in module["types"]:
            public=decl.pop("public",True)
            decl.pop("version",None)
            decl["id"]=lookup("type",decl["id"])
            for field in decl.get("fields",decl.get("variants",[])):
                field[1]=typ(field[1],decl.get("typeParams",()),public)
        for fn in module["functions"]:
            public=fn.pop("public",True)
            fn.pop("version",None)
            fn["id"]=lookup("function",fn["id"])
            formals=fn.get("typeParams",[])
            fn["result"]=typ(fn["result"],formals,public)
            for key in ("params","locals"):
                for param in array(fn[key]):
                    param[1]=typ(param[1],formals,public and key=="params")
            for constraint in fn.get("witnessParams",[]):
                constraint[1]=[typ(t,formals,public) for t in constraint[1]]
                constraint[2]=typ(constraint[2],formals,public)
            for _,_,_,op in source_ops(fn["body"]):
                kind=op[0]
                if kind in ("call","apply","workers.run","irq.bind"):
                    pos=2 if kind in ("workers.run","irq.bind") else 1
                    check(len(op)>pos and isinstance(op[pos],str),"InvalidModuleCall",kind)
                    op[pos]=lookup("function",op[pos])
                if kind=="apply":
                    check(len(op)>=4,"InvalidModuleCall",kind)
                    op[2]=[typ(t,formals) for t in array(op[2])]
                    op[3]=[lookup("function",f) for f in array(op[3])]
                if kind in TYPE_SELECTOR|{"loan.raw"}:
                    check(len(op)>1,"InvalidModuleOperation",kind)
                    op[1]=typ(op[1],formals)
        for signature in module.get("foreign",{}).get("signatures",[]):
            signature["params"]=[typ(t,public=True) for t in signature["params"]]
            signature["result"]=typ(signature["result"],public=True)
        for binding in module.get("foreign",{}).get("bindings",[]):
            if "function" in binding:
                binding["function"]=lookup("function",binding["function"])
    identity={"format":"AURA.Core1.SystemModuleResolution/1","resolution":resolution,"definitions":definitions}
    return source,identity


def contracts(plan,identity,modules):
    result={}
    functions={f["id"]:f for f in plan["functions"]}
    for key,decl in identity["definitions"].items():
        if not decl["public"] or decl["module"] not in modules:
            continue
        symbol=decl["symbol"]
        if decl["kind"]=="type":
            layout=plan["types"].get(symbol)
            if layout is not None:
                result[key]=layout
        elif symbol in functions:
            fn=functions[symbol]
            result[key]={k:fn[k] for k in ("abi","result","parameterModes","resultMode","effects","lifetimeBasis") if k in fn}
    return result


def prepare(model,lock,store):
    check((lock is None)==(store is None),"InvalidPackageLock","lockfile and store must be provided together")
    parts={}
    resolution=None
    checked={}
    try:
        if lock is not None:
            data=packages.read(lock,"InvalidPackageLock")
            doc,checked=packages.load_lock(data,store)
            model,resolution=packages.merge(model,doc,checked)
            parts["input-module-lock.json"]=data
            for owner,pkg in checked.items():
                parts["input-package-"+owner+".aulib"]=canonical(pkg)
        resolved,identity=bind(model,resolution)
    except (TypeError,KeyError,IndexError,AttributeError) as exc:
        raise Diagnostic("InvalidModuleDeclaration","invalid shape in a module declaration or operand","frontend", "profile") from exc
    identity["packageContracts"]={key:pkg["validation"]["contracts"] for key,pkg in checked.items()}
    return resolved,{"identity":identity,"parts":parts}


def persist(delivery,work):
    parts={**delivery["parts"],"module-identity.json":canonical(delivery["identity"])}
    result={}
    for key,data in parts.items():
        target=work/key
        target.write_bytes(data)
        result[key]=target
    return result


def replay(model,artifacts):
    saved=json.loads(artifacts["module-identity.json"].read_bytes())
    resolution=None
    locked="input-module-lock.json" in artifacts
    expected={}
    if locked:
        def reader(store,owner,version,pin):
            key="input-package-"+owner+".aulib"
            check(key in artifacts,"PackageMissing",owner)
            return packages.admit(packages.read(artifacts[key],"PackageMissing"),pin)
        doc,checked=packages.load_lock(packages.read(artifacts["input-module-lock.json"],"InvalidPackageLock"),None,reader)
        model,resolution=packages.merge(model,doc,checked)
        expected={key:pkg["validation"]["contracts"] for key,pkg in checked.items()}
    check({k for k in artifacts if k.startswith("input-package-")}==
          {"input-package-"+owner+".aulib" for owner in expected},"PackageLockClosure","captured packages")
    model,identity=bind(model,resolution)
    identity["packageContracts"]=expected
    check(identity==saved,"PackageValidationMismatch","module identity replay")
    return model


def verify_contracts(plan,identity):
    resolution=identity["resolution"]
    if not resolution:
        return
    packages.verify_definitions(identity["definitions"],resolution["checkedDefinitions"])
    for owner,expected in identity["packageContracts"].items():
        mids={mid for mid,value in resolution["moduleOwners"].items() if value==owner}
        check(contracts(plan,identity,mids)==expected,"PackageContractMismatch",owner)
