"""Cross-check the application roots of six exact, statically linked AURA products."""
from bisect import bisect_right
from collections import Counter, defaultdict, deque
import os
import re
import struct
import subprocess
import sys

from inputs import BASE, DEST, OUT, ROOT, canonical, check, digest, load, save, sha

sys.path.insert(0,str(ROOT/"archive/core0-rc1"))
from w5 import elf


LABELS=("q1","q2","q4","q5","q7-old","q7-updated")


def gnu(*argv):
    return subprocess.check_output(argv,env={**os.environ,"LC_ALL":"C"},text=True)


def trees(value):
    if isinstance(value,list):
        if value and isinstance(value[0],str):
            yield value
        for child in value:
            yield from trees(child)


def names(image):
    result={}
    for line in gnu("nm","-n","--defined-only",image).splitlines():
        address,_,name=line.split(None,2)
        result[name]=int(address,16)
    return result


def elf_sections(raw):
    h=elf.HEADER.unpack_from(raw)
    table=[elf.SH.unpack_from(raw,h[6]+i*h[11]) for i in range(h[12])]
    strings=table[h[13]]
    def name(row):
        off=strings[4]+row[0]
        return raw[off:raw.index(b"\0",off)].decode("ascii")
    return {name(row):row for row in table}


def system_roots(raw,symbols):
    sections=elf_sections(raw)
    by_addr=defaultdict(list)
    for name,address in symbols.items():
        by_addr[address].append(name)
    def describe(address):
        return {"address":address,"symbols":sorted(by_addr[address])}
    arrays={}
    resolvers=[]
    for name,row in sections.items():
        data=raw[row[4]:row[4]+row[5]]
        if row[1] in (14,15,16):  # ELF init, fini, preinit arrays
            arrays[name]=[describe(value) for (value,) in struct.iter_unpack("<Q",data)]
        if row[1]==4:
            for offset,info,addend in elf.RELA.iter_unpack(data):
                if info & 0xffffffff==37:  # x86-64 IRELATIVE
                    resolvers.append({"section":name,"slot":offset,**describe(addend)})
    return {"entry":describe(elf.HEADER.unpack_from(raw)[4]),"arrays":arrays,"irelative":resolvers,
            "startupSections":{name:{"address":s[3],"bytes":s[5]} for name,s in sections.items()
                               if name in (".init",".fini",".tdata",".tbss",".eh_frame")}}


def direct_transfers(image,machine):
    """Use final instruction operands, including branches without an ET_REL relocation."""
    rows=sorted((v["address"],v["address"]+v["size"],key) for key,v in machine.items())
    starts=[a for a,_,_ in rows]
    def owner(address):
        i=bisect_right(starts,address)-1
        if i>=0 and address<rows[i][1]:
            return rows[i][2]
        return None
    dump=gnu("objdump","-dw","--no-show-raw-insn",f"--start-address={starts[0]}",
             f"--stop-address={rows[-1][1]}",image)
    direct=defaultdict(set)
    indirect=defaultdict(list)
    for line in dump.splitlines():
        match=re.match(r"^\s*([a-f0-9]+):\s+(callq?|j\w+)\s+(.+)",line)
        if not match:
            continue
        addr,op,arg=match.groups()
        src=owner(int(addr,16))
        if src is None:
            continue
        if arg.startswith("*"):
            indirect[src].append([int(addr,16),op,arg])
        else:
            target=int(arg.split()[0],16)
            dst=owner(target)
            if dst and (src!=dst or op.startswith("call")):
                check(machine[dst]["address"]==target,"branch into another application body")
                direct[src].add(dst)
    return direct,indirect


def object_relocations(path):
    """Read named relocation destinations, input section, offset and signed addend via GNU."""
    section=None
    for line in gnu("readelf","-Wr",path).splitlines():
        header=re.match(r"Relocation section '\.rela([^']+)'",line)
        if header:
            section=header.group(1)
            continue
        site=re.match(r"^([0-9a-f]+)\s+[0-9a-f]+\s+(R_\S+)\s+[0-9a-f]+\s+(\S+)\s+([+-])\s+([0-9a-f]+)$",line.strip())
        if site:
            pos,kind,target,sign,value=site.groups()
            yield [path.name,section,int(pos,16),kind,target,int(sign+value,16)]


def function_evidence(folder):
    """Check raw ET_REL symbol extent, origin spans, relocation table and patched RX bytes."""
    ir=folder/"program.build"
    product=folder/"program"
    machine=load(ir/"native-machine.json")
    image=product.read_bytes()
    obj=elf.File((ir/"structured.o").read_bytes(),1)
    check(machine["image"]==digest(image) and machine["object"]==digest(obj.raw),"machine input pins")
    symbols=names(product)
    h=elf.HEADER.unpack_from(image)
    ph=[elf.PH.unpack_from(image,h[5]+i*h[9]) for i in range(h[10])]
    functions={}
    for key,row in machine["functions"].items():
        sym=obj.by_name[row["symbol"]]
        off=sym.address
        check(sym.kind==2 and sym.section==row["section"] and sym.size==row["size"] and
              off==row["spans"][0][0] and symbols[sym.name]==row["address"],key)
        end=off
        for lo,hi,_ in row["spans"]:
            check(lo==end and hi>lo,key+" origin range")
            end=hi
        check(end==off+sym.size,key+" complete origin")
        code=obj.data(sym.section)[off:end]
        linked=bytearray(code)
        relocs=[]
        for site in obj.relocs:
            pos=site["offset"]
            if site["section"]!=sym.section or not off<=pos<end:
                continue
            target=site["symbol"]
            relocs.append([pos-off,site["kind"],target,site["addend"]])
            value=symbols[target]+site["addend"]-(row["address"]+pos-off)
            struct.pack_into("<i",linked,pos-off,value)
        expected=[[pos-off,kind,target,addend] for pos,kind,target,addend,addr in row["relocations"]
                  if symbols[target]==addr]
        check(len(expected)==len(row["relocations"]) and relocs==expected,key+" relocations")
        start,=[p[2]+row["address"]-p[3] for p in ph if p[0]==1 and p[1]&1 and
                p[3]<=row["address"] and row["address"]+sym.size<=p[3]+p[5]]
        check(image[start:start+sym.size]==linked,key+" linked instructions")
        functions[key]={"symbol":sym.name,"address":row["address"],"bytes":sym.size,"raw":digest(code),
                        "linked":digest(bytes(linked)),"relocations":relocs,
                        "originHash":digest(canonical(row["spans"]))}
    return functions,system_roots(image,symbols)


def native_paths(folder,link,facts,foreign):
    """Record indirect edges whose instructions are emitted in the native adapters."""
    image=folder/"program"
    symbols=names(image)
    def instruction(function,pattern):
        body=gnu("objdump","-dw","--no-show-raw-insn","--disassemble="+function,image)
        relevant=[line.strip() for line in body.splitlines() if re.search(r"^\s*[a-f0-9]+:\s+",line)
                  and re.search(pattern,line)]
        check(len(relevant)==1,[function,pattern,relevant])
        return relevant[0]
    result={}
    if link.get("workerBindings"):
        worker,=link["workerBindings"]
        shim="aura_exec_workers_"+worker.encode().hex()
        src=ROOT/"runtime/execution_workers.c"
        check(sha(src)==link["sources"][src.name],"archived worker source")
        check("team->entry(&w->result, &arg);" in src.read_text() and
              "pthread_create(&w->thread, NULL, enter, w)" in src.read_text(),"worker ABI")
        result["worker"]={
            "crtMainAddress":instruction("_start",rf"\$0x{symbols['main']:x},%rdi"),
            "crtStart":instruction("_start",r"call\s+.*<__libc_start_main>"),
            "applicationEntry":instruction("main",rf"call\s+.*<{link['entry']}>"),
            "binding":instruction(link["entry"],rf"call\s+.*<{shim}>"),
            "workerAddress":instruction(shim,rf"lea\s+.*<{facts[worker]['symbol']}>"),
            "shimTail":instruction(shim,r"jmp\s+.*<aura_exec_run>"),
            "nativeThreadEntry":instruction("aura_exec_run",rf"\$0x{symbols['enter']:x},%edx"),
            "pthreadCreate":instruction("aura_exec_run",r"call\s+.*<.*pthread_create.*>"),
            "workerIndirect":instruction("enter",r"call\s+\*"),
            "pthreadJoin":instruction("aura_exec_run",r"call\s+.*<.*pthread_join.*>"),
            "checkedSource":sha(src)}
    if "taggedStep" in foreign and "taggedRound" in foreign:
        binding=foreign["taggedStep"]
        wrapper="aura_r14_abi_callback_"+binding["id"]
        owner=foreign["taggedRound"]["symbol"]
        exposed=binding["symbol"]
        result["taggedCallback"]={
            "functionAddress":instruction("aura_r14_abi_addr_"+binding["id"],rf"lea\s+.*<{wrapper}>"),
            "providerIndirect":instruction(owner,r"call\s+\*"),
            "providerDirect":instruction(owner,rf"call\s+.*<{exposed}>"),
            "protectedWrapper":instruction(wrapper,rf"jmp\s+.*<{exposed}>"),
            "exportAdapter":instruction(exposed,rf"call\s+.*<{facts[binding['function']]['symbol']}>")}
    return result


def classify(folder):
    ir=folder/"program.build"
    plan=load(ir/"semantic-plan.json")
    link=load(ir/"runtime-link.json")
    manifest=load(folder/"program.manifest.json")
    funcs={f["id"]:f for f in plan["functions"]}
    current=load(ir/"native-machine.json")["functions"]
    facts,system=function_evidence(folder)
    check(facts.keys()==funcs.keys(),"application coverage")
    symbols={f["symbol"]:name for name,f in facts.items()}
    direct,indirect=direct_transfers(folder/"program",current)
    foreign=plan.get("foreign",{}).get("bindings",{})
    aliases={b["symbol"]:b["function"] for b in foreign.values() if "function" in b}
    callbacks=defaultdict(list)
    address_sites=[]
    roots=defaultdict(set)
    roots[plan["entry"]].add("project entry")
    for sym,fn in aliases.items():
        roots[fn].add("export "+sym)
    module_file=ir/"module-identity.json"
    if module_file.exists():
        public={v["symbol"] for v in load(module_file)["definitions"].values() if v["kind"]=="function" and v["public"]}
        for name in funcs:
            original=plan["specializations"].get(name,[name])[0]
            if original in public:
                roots[name].add("Mod/1 public definition")

    for name,f in funcs.items():
        workers=set()
        for node in trees(f["body"]):
            if node[0]=="workers.run":
                workers.add(node[2])
                roots[node[2]].add("worker binding")
            elif node[0]=="fn.addr":
                binding=foreign[node[1]]
                address_sites.append([name,binding["id"],binding["signature"],binding["symbol"]])
                if "function" in binding:
                    roots[binding["function"]].add("function address")
            elif node[0]=="fn.call":
                callbacks[name].append(node[2])
        check(set(f["calls"])==direct[name]|workers,name+" machine/source call edges")
    inbound=[]
    startup=elf.File((ir/"structured.o").read_bytes(),1).by_name["main" if link.get("hostedInputs") else "_start"]
    for filename in link["linkOrder"]:
        for row in object_relocations(ir/filename):
            target=row[4]
            if target not in symbols and target not in aliases:
                continue
            if filename=="structured.o" and not (
                    row[1]==startup.section and startup.address<=row[2]<startup.address+startup.size):
                continue
            inbound.append(row)
            if filename!="structured.o":
                roots[(symbols|aliases)[target]].add("object reference "+filename)
    root_nodes=sorted(roots)
    paths={r:[r] for r in root_nodes}
    pending=deque(root_nodes)
    while pending:
        src=pending.popleft()
        for dst in sorted(direct[src]):
            if dst not in paths:
                paths[dst]=paths[src]+[dst]
                pending.append(dst)
    def status(f):
        if any(reason.startswith(("worker binding","object reference","function address","export ")) for reason in roots.get(f,())):
            return "address-reachable"
        return "reachable" if f in paths else "unknown"
    for name in sorted(funcs):
        row=facts[name]
        row.update(definition=funcs[name]["definition"],directTargets=sorted(direct[name]),
                   roots=sorted(roots.get(name,set())),rootPath=paths.get(name),classification=status(name))
    return {"buildID":manifest["buildID"],"image":sha(folder/"program"),"plan":sha(ir/"semantic-plan.json"),
            "object":sha(ir/"structured.o"),"functions":facts,"systemRoots":system,
            "workerBindings":link.get("workerBindings",[]),"foreignBindings":foreign,
            "nativePaths":native_paths(folder,link,facts,foreign),
            "addressSites":sorted(address_sites),"indirectCalls":{k:dict(Counter(v)) for k,v in callbacks.items()},
            "indirectApplicationBranches":dict(indirect),"inboundRelocations":inbound,
            "missingClosedPaths":sorted(funcs.keys()-paths.keys()),"counts":dict(Counter(status(f) for f in funcs))}


if __name__=="__main__":
    results={key:classify(OUT/"inputs"/key) for key in LABELS}
    check(results["q4"]["functions"]["squareWorker"]["classification"]=="address-reachable","Q4 worker")
    check({row[0] for row in results["q4"]["inboundRelocations"]}>={"execution-worker-bindings.o"},"Q4 wrapper")
    check("taggedStep" in results["q5"]["foreignBindings"] and
          results["q5"]["functions"]["taggedStep"]["classification"]=="address-reachable","Q5 callback")
    save(DEST/"o7-reachability.json",{"base":BASE,"format":"AURA.O7.Reachability/1","products":results})
    for key,case in results.items():
        print(key,case["counts"],len(case["missingClosedPaths"]),"outside the observed root closure")
