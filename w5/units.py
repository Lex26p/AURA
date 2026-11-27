"""Package W4's accepted assembly by module. Every instruction line is copied verbatim."""
from collections import defaultdict
from .support import check


def units(assembly, model):
    lines=assembly.splitlines(keepends=True)
    owners={symbol:tuple(info["source"][:2]) for symbol,info in model["symbols"].items()}
    groups=defaultdict(list)
    seen=set()
    i=lines.index(".text\n")+1
    header="".join(lines[:i])
    trailer='.section .note.GNU-stack,"",@progbits\n'
    while i<len(lines) and lines[i]!=trailer:
        if lines[i]==".section .rodata\n":
            i+=1
        start=i
        section=".text"
        if lines[i].startswith(".balign "):
            section=".section .rodata"
            i+=1
        check(lines[i].startswith(".globl "),"AssemblyPartition","expected global definition")
        symbol=lines[i].strip().split()[1]
        check(symbol in owners and symbol not in seen,"AssemblyPartition",symbol)
        seen.add(symbol)
        end=lines.index(".size "+symbol+", .-"+symbol+"\n",i)+1
        if end<len(lines) and lines[end]=="    .byte 0\n":
            end+=1
        groups[owners[symbol]].append(section+"\n"+"".join(lines[start:end]))
        i=end
    check(seen==set(owners) and lines[i:]==[trailer],"AssemblyPartition","all definitions and sections accounted for")
    return [(list(owner),header+"".join(groups[owner])+trailer) for owner in sorted(groups)]
