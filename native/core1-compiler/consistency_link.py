"""Independently reconstruct platform objects and the final link with trusted tool arguments."""
from pathlib import Path
from tempfile import TemporaryDirectory
import shlex

from allocation_link import CC_FLAGS, LD_FLAGS, command
from consistency_inputs import HERE, ROOT, ensure, match, tool_paths
from publication import file_hash


def reproduce(plan, ir, link, image):
    from task_link import LINK_FLAGS
    tools = tool_paths()
    hosted = bool(plan.get("executionModel"))
    link_flags = LINK_FLAGS if hosted else LD_FLAGS
    ensure(link["ldFlags"]==link_flags and link["ccFlags"]==CC_FLAGS, "LinkContract", "compiler flags")
    order = link["linkOrder"]
    ensure(isinstance(order,list) and len(set(order))==len(order) and set(order)==set(link["objectHashes"]),
           "LinkContract","object order")
    source = "execution_regions.c" if hosted else "machine_regions.c" if plan.get("machineModel") else "regions.c"
    workers = ["-std=c11","-O2","-Wall","-Wextra","-Werror","-fno-pie","-pthread","-c"]
    cc = {"structured-runtime.o":("structured.c",CC_FLAGS), "regions.o":(source,CC_FLAGS),
          "execution-workers.o":("execution_workers.c",workers),
          "execution-ownership.o":("execution_ownership.c",[*CC_FLAGS,"-pthread"]),
          "machine-devices.o":("machine_devices.c",CC_FLAGS)}
    alternate = {"execution-worker-bindings.o":"execution-workers.s"}
    headers = {}
    with TemporaryDirectory(prefix="aura-link-check-") as tmp:
        work=Path(tmp)
        for name in order:
            ensure(Path(name).name==name and name.endswith(".o"),"ObjectIdentity",name)
            pin=link["objectHashes"][name]
            match(ir/name,pin,"ObjectIdentity")
            if name=="machine-foreign.o":
                ensure(link.get("provider")==pin,"RuntimeIdentity",name)
                continue
            if name in cc:
                filename,flags = cc[name]
                if name=="execution-workers.o":
                    ensure(link["workerCCFlags"]==flags,"RuntimeIdentity",name)
                path=ROOT/"runtime"/filename
                deps=work/"dependencies"
                command([tools["cc"],*flags,"-MD","-MF",deps,path,"-o",work/name],work)
                dependency_text=deps.read_text().replace("\\\n"," ")
                for token in shlex.split(dependency_text.split(": ",1)[1]):
                    item=Path(token).resolve(strict=True)
                    if not item.is_relative_to(ROOT):
                        headers[str(item)]=file_hash(item)
            else:
                assembly=ir/alternate.get(name,Path(name).with_suffix(".s").name)
                ensure(assembly.is_file(),"ObjectIdentity",name,"assembly in checked bundle")
                command([tools["as"],"--64",assembly,"-o",work/name],work)
            match(work/name,pin,"NativeObjectMismatch")
        linker = [tools["cc"],*LINK_FLAGS] if hosted else [tools["ld"],*LD_FLAGS,"-T",HERE/"allocation.ld"]
        command([*linker,*[ir/name for name in order],"-o",work/"checked-elf"],work)
        match(work/"checked-elf",file_hash(image),"LinkImageMismatch")
    return {"objects":list(order),"headers":headers,"elf":file_hash(image)}
