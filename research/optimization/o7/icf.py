"""Test byte-equality candidates against their relocations, source contracts and identity."""
from collections import defaultdict
from itertools import combinations
import shutil

from inputs import BASE, DEST, OUT, canonical, check, digest, load, save, sha
from reachability import elf, elf_sections, function_evidence, gnu


def candidate_pairs(key,graph):
    folder=OUT/"inputs"/key
    ir=folder/"program.build"
    plan=load(ir/"semantic-plan.json")
    model={f["id"]:f for f in plan["functions"]}
    identity=ir/"module-identity.json"
    declarations={v["symbol"]:(k,v) for k,v in load(identity)["definitions"].items()
                  if v["kind"]=="function"} if identity.exists() else {}
    facts,_=function_evidence(folder)
    # Compare the bytes directly; digests in the receipt are for later verification.
    obj=elf.File((ir/"structured.o").read_bytes(),1)
    groups=defaultdict(list)
    for key_,row in facts.items():
        sym=obj.by_name[row["symbol"]]
        groups[obj.data(sym.section)[sym.address:sym.address+sym.size]].append(key_)
    pairs=[]
    equivalent=defaultdict(list)
    for raw,group in groups.items():
        if len(group)<2:
            continue
        for a,b in combinations(sorted(group),2):
            sides=[]
            types=[]
            for k in (a,b):
                f=model[k]
                visible=graph["functions"][k]["roots"]
                synonym,module=declarations.get(k,(f["definition"],{}))
                contract={n:f[n] for n in ("abi","parameterModes","resultMode","result","effects","cleanup")}
                contract["parameterTypes"]=[item[1] for item in f["params"]]
                descriptors={}
                for ty in [*contract["parameterTypes"],contract["result"]]:
                    t=plan["types"][ty]
                    descriptors[ty]={name:t[name] for name in ("identity","size","align","ownership","representation")}
                types.append(contract)
                sides.append({"id":k,"sourceName":synonym,"definitionID":module.get("definitionID",f["definition"]),
                              "owner":module.get("owner"),"publicModuleExport":module.get("public",False),
                              "contract":contract,"layouts":descriptors,"symbol":facts[k]["symbol"],
                              "address":facts[k]["address"],"linkedBodyHash":facts[k]["linked"],
                              "roots":visible,"relocations":facts[k]["relocations"],
                              "machineOrigins":facts[k]["originHash"],
                              "operationIDs":digest(canonical([op["id"] for op in f["operations"]]))})
                equivalent[raw,canonical(facts[k]["relocations"])].append(k)
            same_relocs=facts[a]["relocations"]==facts[b]["relocations"]
            check(sides[0]["definitionID"]!=sides[1]["definitionID"] and
                  sides[0]["operationIDs"]!=sides[1]["operationIDs"] and
                  facts[a]["address"]!=facts[b]["address"],"independent functions")
            pairs.append({"bytes":len(raw),"objectBodyHash":digest(raw),"sameRelocations":same_relocs,
                          "sameSemanticContract":types[0]==types[1],"sides":sides})
    matched=sum(len(raw)*(len(set(group))-1) for (raw,relocs),group in equivalent.items())
    sections=elf_sections((folder/"program").read_bytes())
    return {"buildID":load(folder/"program.manifest.json")["buildID"],"elf":sha(folder/"program"),
            "object":sha(ir/"structured.o"),"debugSections":sorted(n for n in sections if n.startswith((".debug_",".zdebug_"))),
            "nominalExcessBytesBeforeRelocation":matched,"pairs":sorted(pairs,key=lambda d:d["bytes"])}


def toolchain():
    tools={}
    for candidate in ("ld","ld.lld","ld.lld-21","ld.gold"):
        path=shutil.which(candidate)
        if path:
            tools[candidate]={"version":gnu(path,"--version").splitlines()[0],
                              "icfHelp":[line.strip() for line in gnu(path,"--help").splitlines() if "icf" in line.lower()]}
        else:
            tools[candidate]=None
    return tools


if __name__=="__main__":
    graph=load(DEST/"o7-reachability.json")
    products={k:candidate_pairs(k,graph["products"][k]) for k in ("q2","q7-old","q7-updated")}
    for case,size in zip(products.values(),(125,249,249),strict=True):
        check(case["nominalExcessBytesBeforeRelocation"]==size,"matched input bytes")
    q5=graph["products"]["q5"]
    check("taggedCallback" in q5["nativePaths"] and q5["addressSites"],"external address control")
    save(DEST/"o7-icf.json",{"format":"AURA.O7.ICFComparison/1","base":BASE,"products":products,
         "q5Callback":{"elf":q5["image"],**q5["nativePaths"]["taggedCallback"]},"tools":toolchain()})
    print("Q2: 125 matching bytes. Q7 old and updated: 249 each. Verified distinct identities and addresses.")
