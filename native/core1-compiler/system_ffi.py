"""Checked C ABI descriptions and scoped boundary adapters for Linux x86-64."""
import json
from pathlib import Path

from frontend import Diagnostic
from publication import digest
from system_carrier import foreign_names

ABI="sysv-amd64/1"
UINT={"U8":"uint8_t","U16":"uint16_t","U32":"uint32_t","U64":"uint64_t"}
WIDTH={"U8":1,"U16":2,"U32":4,"U64":8}
PAIR={"id":"Pair","kind":"struct","size":8,"align":4,
      "fields":[{"id":"left","offset":0,"type":"U32"},{"id":"right","offset":4,"type":"U32"}]}
WORDS={"span":"U32","count":2,"mode":"read","lifetime":"static"}
BUILTINS={"aura_ext_mix":(["U32","U32"],["ffi"]), "aura_ext_callback":(["U32"],["ffi"]),
          "aura_ext_load":([{"ptr":"U32","mode":"read"}],["ffi","memory"]),
          "aura_ext_pair":([{"layout":"Pair"}],["ffi","memory"]),
          "htonl":(["U32"],["ffi"]), "ntohl":(["U32"],["ffi"]),
          "aura_ext_words":([],["ffi","memory"])}


def reject(code,resource,reason):
    raise Diagnostic(code,{"resource":resource,"reason":reason},"link","backend")


def signature(declaration):
    return (declaration["abi"],declaration["params"],declaration["result"],sorted(declaration["effects"]))


def trusted_provider(path,work):
    if path is None:
        return None,None,None
    path=Path(path)
    try:
        raw=path.read_bytes()
        manifest=json.loads(raw)
        name=manifest["object"]
        if (manifest["format"]!="AURA.Core1.FFIProvider/1" or not isinstance(name,str)
                or not name or name in (".","..") or Path(name).name!=name or "\\" in name):
            raise ValueError("expected a sibling object and FFIProvider/1")
        data=(path.parent/name).read_bytes()
        if digest(data)!=manifest["objectHash"]:
            raise ValueError("provider object hash differs")
        names=[d["symbol"] for d in manifest["functions"]]
        if len(names)!=len(set(names)):
            raise ValueError("duplicate provider symbols")
        if len({layout["id"] for layout in manifest["layouts"]})!=len(manifest["layouts"]):
            raise ValueError("duplicate provider layouts")
        for d in manifest["functions"]:
            signature(d)
        target=work/"owner-ffi.o"
        target.write_bytes(data)
        return manifest,target,{"manifest":digest(raw),"objectHash":digest(data),"object":name,
                                "functions":names,"layouts":manifest["layouts"]}
    except (ValueError,OSError,KeyError,TypeError) as exc:
        reject("InvalidFFIProvider",path.name,str(exc))


def verify_contracts(system,functions,provider):
    layouts={layout["id"]:layout for layout in system["layouts"]}
    extra={} if provider is None else {d["symbol"]:d for d in provider["functions"]}
    provided_layouts={} if provider is None else {l["id"]:l for l in provider["layouts"]}
    seen={export["symbol"] for export in system["exports"]}
    for decl in system["imports"]:
        name=decl["symbol"]
        if name in seen or name.startswith(("aura_r5","aura_r6","aura_r7","aura_f_")):
            reject("IncompatibleForeignABI",name,"ambiguous or reserved binding")
        seen.add(name)
        if name in BUILTINS:
            params,effects=BUILTINS[name]
            expected=(ABI,params,WORDS if name=="aura_ext_words" else "U32",effects)
            if name=="aura_ext_pair" and layouts.get("Pair")!=PAIR:
                reject("IncompatibleLayout","Pair","declaration disagrees with independent C fixture")
        elif name in extra:
            expected=signature(extra[name])
            for typ in decl["params"]:
                if isinstance(typ,dict) and "layout" in typ and (
                        typ["layout"] not in layouts or provided_layouts.get(typ["layout"])!=layouts[typ["layout"]]):
                    reject("IncompatibleLayout",typ["layout"],"provider and caller disagree on layout")
        else:
            reject("UnresolvedSymbol",name,"no owner-selected provider defines this symbol")
        if len(decl["params"])>6 or signature(decl)!=expected:
            reject("IncompatibleForeignABI",name,"declared signature or effects differ from the provider contract")
    for exp in system["exports"]:
        fn=functions[exp["function"]]
        if exp["abi"]!=ABI or fn["result"] not in ("U8","U32") or any(p["type"] not in ("U8","U32") for p in fn["params"]):
            reject("IncompatibleForeignABI",exp["symbol"],"export requires a concrete scalar ABI")
        if exp["symbol"].startswith(("aura_r5","aura_r6","aura_r7","aura_f_")) or exp["symbol"] in BUILTINS:
            reject("IncompatibleForeignABI",exp["symbol"],"reserved runtime or fixture symbol")
    if any(d["symbol"]=="aura_ext_callback" for d in system["imports"]):
        callback=next((e for e in system["exports"] if e["symbol"]=="aura_exported_step"),None)
        if not callback:
            reject("UnresolvedSymbol","aura_exported_step","C callback requires an exported AURA function")
        fn=functions[callback["function"]]
        if fn["result"]!="U32" or [p["type"] for p in fn["params"]]!=["U32"]:
            reject("IncompatibleForeignABI",callback["symbol"],"callback must accept and return one U32")


def layout_declarations(layouts):
    lines=[]
    for idx,layout in enumerate(layouts):
        name="AuraLayout"+str(idx)
        size,alignment=layout["size"],layout["align"]
        if layout["kind"]=="enum":
            lines.append(f"typedef {UINT[layout['repr']]} {name};")
        else:
            lines.append(f"typedef struct __attribute__((aligned({alignment}))) {{")
            if layout["kind"]=="sum":
                lines.append(f"  {UINT[layout['repr']]} tag;")
                variants=[v for v in layout["variants"] if v["payload"]!="Unit"]
                if variants:
                    lines.append("  union {")
                    lines.extend(f"    {UINT[v['payload']]} member{i};" for i,v in enumerate(variants))
                    lines.append("  } payload;")
            else:
                end=0
                for i,field in enumerate(layout["fields"]):
                    padding=field["offset"]-end
                    if padding:
                        lines.append(f"  uint8_t pad{i}[{padding}];")
                    lines.append(f"  {UINT[field['type']]} field{i};")
                    end=field["offset"]+WIDTH[field["type"]]
                if size>end:
                    lines.append(f"  uint8_t tail[{size-end}];")
            lines.append(f"}} {name};")
        lines.append(f'_Static_assert(sizeof({name})=={size} && _Alignof({name})=={alignment},"layout");')
        for i,field in enumerate(layout.get("fields",[])):
            lines.append(f'_Static_assert(offsetof({name},field{i})=={field["offset"]},"offset");')
    return lines


def adapt_ffi(system):
    lines=layout_declarations(system["layouts"])
    layouts={layout["id"]:(i,layout) for i,layout in enumerate(system["layouts"])}
    for i,imp in enumerate(system["imports"]):
        name=imp["symbol"]
        types,setup,args=[],[],[]
        for j,typ in enumerate(imp["params"]):
            arg="a"+str(j)
            if isinstance(typ,str):
                ctype=UINT[typ]
                args.append(f"({ctype}){arg}")
            else:
                if "ptr" in typ:
                    ctype=("const " if typ["mode"]=="read" else "")+UINT[typ["ptr"]]+" *"
                    size=align=WIDTH[typ["ptr"]]
                    write=int(typ["mode"]=="mut")
                else:
                    number,layout=layouts[typ["layout"]]
                    ctype="AuraLayout"+str(number)
                    size,align,write=layout["size"],layout["align"],0
                setup+= [f"  void *p{j}=aura_r7_borrow({arg},{size},{align},{write});",
                         f"  if (!p{j}) return 0;"]
                if "ptr" in typ:
                    args.append(f"({ctype})p{j}")
                else:
                    setup.extend([f"  {ctype} record{j};",f"  memcpy(&record{j},p{j},sizeof(record{j}));"])
                    args.append(f"record{j}")
            types.append(ctype)
        output=imp["result"]
        span=isinstance(output,dict)
        result="const "+UINT[output["span"]]+" *" if span else UINT[output]
        params=", ".join(types) or "void"
        lines.append(f'extern {result} external{i}({params}) __asm__("{name}");')
        words=", ".join(f"uint32_t a{j}" for j in range(len(types))) or "void"
        lines.append(f"uint32_t aura_r7_{foreign_names(system)[name]}({words}) {{")
        lines.append("  (void)aura_r7(S_NULL,0,0,0,0,0);")
        lines+=setup
        call=f"external{i}({', '.join(args)})"
        if span:
            width=WIDTH[output["span"]]
            lines.append(f"  {result} foreign_data={call};")
            lines.append(f"  return aura_r7_region((void *)foreign_data,{output['count']*width},{width},0,S_EXTERNAL);")
        else:
            lines.append(f"  return {call};")
        lines.append("}")
    return lines
