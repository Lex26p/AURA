"""One-for-one diagnostic changes to GAS section directives on admitted instances."""
from hashlib import sha256

from inputs import canonical


def split_assembly(assembly, plan, machine, lowering):
    lines=assembly.decode("ascii").splitlines(keepends=True)
    records={}
    for fn in plan["functions"]:
        name=fn["id"]
        symbol=machine["functions"][name]["symbol"]
        expected=".globl "+symbol+"\n"
        if lines.count(expected)!=1:
            raise ValueError("missing or repeated global "+symbol)
        start=lines.index(expected)-1
        if lines[start]!=".text\n" or lines[start+2]!=".type "+symbol+",@function\n":
            raise ValueError("unexpected section and function declaration for "+name)
        material=[fn["definition"],name]
        section=".text.aura."+sha256(canonical(material)).hexdigest()
        lines[start]='.section '+section+',"ax",@progbits\n'
        ranges=lowering["functions"][name]["lines"]
        if ranges[0][0]!=start+1 or lines[ranges[-1][1]-2]!=".size "+symbol+",.-"+symbol+"\n":
            raise ValueError("lowering extent "+name)
        records[name]={"section":section,"symbol":symbol,"definition":fn["definition"],
                       "instance":name,"firstLine":start+1,"lastLine":ranges[-1][1]-1}
    if len({r["section"] for r in records.values()})!=len(records):
        raise ValueError("duplicate section identity")
    return "".join(lines).encode("ascii"),records


def gc_roots(plan, symbols, model):
    """External entry mechanisms are roots even when an AURA call is absent."""
    result={}
    def keep(name,reason):
        result.setdefault(name,[]).append(reason)
    def app(name,reason):
        keep(symbols[name]["symbol"],reason)
    hosted=bool(plan.get("executionModel"))
    keep("_start","ELF entry")
    if hosted:
        keep("main","CRT entry to AURA")
    app(plan["entry"],"AURA entry")
    for name in plan.get("workerFunctions",[]):
        app(name,"worker callback")
        keep("aura_exec_workers_"+name.encode().hex(),"worker registration shim")
    for row in plan.get("foreign",{}).get("bindings",{}).values():
        keep(row["symbol"],"foreign import" if row.get("import") else "ABI binding")
        if "function" in row:
            app(row["function"],"exported ABI implementation")
    # This diagnostic classifies three fixed clients. Admit no unhandled
    # startup contracts, packaged-module exports or foreign binding shapes.
    if plan.get("startup") or any("exports" in m or "example" in m for m in model["modules"]):
        raise ValueError("new roots require review before this experiment")
    return result


def app_symbols(program, symbols, nm):
    present={s.split()[-1] for s in nm(program).splitlines() if s.split()}
    return sorted(name for name,info in symbols.items() if info["symbol"] in present), present
