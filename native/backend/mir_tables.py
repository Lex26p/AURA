"""Build-time projection of the existing ISA and result catalogs into Core0 constants."""
from pathlib import Path
import json
from w4.isa import REG, FLAGS, CONDITIONS, IDS, CALLER


def constant(v):
    if type(v) is str:
        return repr(v)
    if type(v) is int:
        return f"jUint({v})"
    if type(v) is list:
        return "["+",".join(map(constant,v))+"]"
    if type(v) is dict:
        return "{"+",".join(f"{k!r}:{constant(val)}" for k,val in v.items())+"}"
    raise ValueError(v)


def source():
    out=[]
    initial=[]
    def table(name,table_slot,rows):
        entries=list(rows.items())
        for i in range(0,len(entries),6):
            fn=name+str(i)
            body="".join(f"    jPut(table,{k!r},{constant(v)})\n" for k,v in entries[i:i+6])
            out.append(f"def {fn}(table):\n"+body+"    return table\n")
            initial.append((table_slot,fn))
    forms=json.loads((Path(__file__).resolve().parents[2]/"catalog/results.json").read_bytes())["forms"]
    table("mxCodec","CODECS",{f["id"]:{**f,"bytes":4 if f["codec"]=="eax.u8-overflow/1" else 8,
          "align":4,"returnChannel":"eax" if f["codec"]=="eax.u8-overflow/1" else "hidden-out"} for f in forms})
    table("mxOpc","OPCODES",IDS)
    table("mxRegData","REGDATA",{k:{"kind":"reg","name":n,"bits":w} for k,(n,w) in REG.items()})
    aliases={}
    for r,(n,w) in REG.items():
        aliases.setdefault(n,{})[str(w//8)]=r
    table("mxAlias","ALIASES",aliases)
    table("mxCC","CC",CONDITIONS)
    steps=[]
    for start in range(0,len(initial),12):
        name="mxTableInit"+str(start)
        out.append(f"def {name}():\n"+"".join(f"    {fn}(rd({slot}))\n" for slot,fn in initial[start:start+12])+"    return 0\n")
        steps.append(name)
    out.append("def mxTables():\n    if rd(CODECS):\n        return 0\n"+
               "".join(f"    wr({slot},jObj())\n" for slot in ("CODECS","OPCODES","REGDATA","ALIASES","CC"))+
               "".join(f"    {fn}()\n" for fn in steps)+
               f"    wr(FLAGS,{constant(FLAGS)})\n    wr(CALLERS,{constant(list(CALLER))})\n    return 0\n")
    return "\n".join(out)
