"""Construct temporary probes from the saved qualified Q4/R15 products. Linux x86-64."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RUNTIME = ROOT / "runtime"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def once(text, needle, replacement):
    assert text.count(needle) == 1, needle
    return text.replace(needle, replacement)


def symbol(name):
    return "aura_place_" + name.encode().hex()


def locks(text, region=False):
    operations = {"mutex_lock":"o5_mlock", "mutex_unlock":"o5_munlock", "rwlock_rdlock":"rdlock",
                  "rwlock_trywrlock":"trywrlock", "rwlock_wrlock":"wrlock", "rwlock_unlock":"rwunlock"}
    domains = {"&c->lock":"CHANNEL", "&g->lock":"GUARD", "&registry":"REGION" if region else "TICKET",
               "&team.gate":"GATE", "&team->gate":"GATE", "&wake_lock":"EPOCH"}
    for op, wrapper in operations.items():
        text = re.sub(r"pthread_" + op + r"\(([^)]+)\)",
                      lambda m: f"{wrapper}({domains[m[1]]},{m[1]})", text)
    return text


def worker_probes(text, group):
    anchors = {
        'if (trace_fd < 0)': 'o5_mark_job(task,phase);\n    if (trace_fd < 0)',
        'uint64_t value = wake_generation;': 'uint64_t value = wake_generation; mark("epoch",value,0);',
        '++wake_generation;': '++wake_generation; mark("notify",wake_generation,0);',
        'while (wake_generation == observed) pthread_cond_wait(&wake_event, &wake_lock);':
            'mark("wait",observed,wake_generation);\n    while (wake_generation == observed) '
            'cond(EPOCH,&wake_event,&wake_lock);\n    mark("waitEnd",observed,wake_generation);',
        'pthread_cond_wait(&team->changed, &team->gate)': 'cond(GATE,&team->changed,&team->gate)',
        'team->entry(&w->result, &arg);': 'boundary("callback",w->index,0);\n        '
            'team->entry(&w->result, &arg);\n        boundary("callbackEnd",w->index,0);',
        'Worker *workers = calloc': f'mark("run",count,(entry=={symbol(group)}));\n    Worker *workers = calloc',
        'if (!workers) return ENOMEM;': 'if (!workers) return ENOMEM;\n    mark("allocated",count,0);',
        'error = pthread_create': 'mark("create",started,0);\n        error = pthread_create',
        'if (error) break;': 'mark("created",started,error); if (error) break;',
        'pthread_cond_broadcast(&team.changed);':'mark("gateOpen",started,0); pthread_cond_broadcast(&team.changed);',
        'require(pthread_join':'mark("join",i,0); require(pthread_join',
        'if (!result) result = workers[i].result;':'mark("joined",i,0); if (!result) result = workers[i].result;',
        'pthread_cond_destroy(&team.changed);':'mark("clean",started,0); pthread_cond_destroy(&team.changed);',
        'free(workers);\n    return result;':'free(workers); mark("runEnd",started,result);\n    return result;'}
    for anchor, replacement in anchors.items():
        text = once(text, anchor, replacement)
    return once(text, 'typedef struct {\n    pthread_mutex_t gate;',
                f'extern void {symbol(group)}(uint64_t *, const uint64_t **);\n'
                'void o5_mark_job(uint64_t,uint64_t);\ntypedef struct {\n    pthread_mutex_t gate;')


def wrapper_sources(assembly, manifest):
    wrappers = {
        "enqueue": ("", 'mark("enqueue",*arg[1],0);'),
        "readTask": ("", 'if (*arg[2]==0) mark("stateRead",*arg[1],*out);'),
        "writeTask": ("", 'if (*arg[2]==0) mark("state",*arg[1],*arg[3]);'),
        "takeReady": ('mark("takeBegin",0,0);','mark("take",*out,0);'),
        "taskOffset": ('mark("indexBegin",0,0);','mark("indexEnd",0,0);'),
        "registerTask": ('mark("regBegin",*arg[1],0);','mark("regEnd",*arg[1],*out);'),
        "cancelTask": ('mark("cancelBegin",*arg[1],0);','mark("cancelEnd",*arg[1],*out);'),
        "completeTask": ('mark("publishBegin",*arg[1],0);','mark("publishEnd",*arg[1],*out);'),
    }
    decl = '#define _POSIX_C_SOURCE 200809L\n#include "q4_probe.h"\n'
    for name,(pre,post) in wrappers.items():
        original = symbol(name)
        needle = "call " + original + "\n"
        expected = sum(f["calls"].get(name,0) for f in manifest["functions"].values())
        assert assembly.count(needle) == expected and expected > 0, name
        assembly = assembly.replace(needle, f"call o5_{name}\n")
        args = "(uint64_t *out,const uint64_t **arg)"
        decl += (f"extern void {original}{args};\nvoid o5_{name}{args} {{ "
                 f"{pre} {original}(out,arg); {post} }}\n")
    return assembly, decl


def math_bracket(asm):
    # Save flags (the next instruction checks multiply overflow) and all
    # registers clobbered by RDTSC. Adjacent empty pair estimates bracket cost.
    def tick(dest, start):
        save = "pushfq\npushq %rax\npushq %rdx\nlfence\nrdtsc\nlfence\nsalq $32,%rdx\norq %rdx,%rax\n"
        if not start:
            save += "subq %fs:o5_tick@tpoff,%rax\n"
        return save + f"movq %rax,%fs:{dest}@tpoff\npopq %rdx\npopq %rax\npopfq\n"
    insn = "mulq %rcx\njc .L" + symbol("squareWorker")
    return once(asm, insn, tick("o5_tick",True)+tick("o5_floor",False)+tick("o5_tick",True)+
                "mulq %rcx\n"+tick("o5_work",False)+"jc .L"+symbol("squareWorker"))


def build(work, base, kind):
    image = base / kind / "program"
    ir = base / kind / "program.build"
    manifest = json.loads((ir/"runtime-link.json").read_bytes())
    stock = [ir / p for p in manifest["linkOrder"]]
    for p in stock:
        assert manifest["objectHashes"][p.name] == "sha256:" + sha(p)
    def command(*args):
        subprocess.run(args,check=True,cwd=work)
    command("cc", *manifest["ldFlags"], *stock, "-o", work/"plain")
    assert sha(work/"plain")==sha(image), "unchanged objects failed to reproduce the baseline ELF"
    objects = {p.name:p for p in stock}
    asm, wrapped = wrapper_sources((ir/"structured.s").read_text(),manifest)
    if kind=="q4":
        asm = math_bracket(asm)
    (work/"app.s").write_text(asm)
    objects["structured.o"] = work/"app.o"
    command("as","--64",work/"app.s","-o",objects["structured.o"])
    for unit,obj in [("execution_regions","regions.o"),("execution_workers","execution-workers.o"),
                     ("execution_ownership","execution-ownership.o")]:
        src = RUNTIME/(unit+".c")
        assert "sha256:"+sha(src)==manifest["sources"][src.name]
        text = once(src.read_text(), '#include <pthread.h>', '#include <pthread.h>\n#include "q4_probe.h"')
        if unit=="execution_workers":
            text=worker_probes(text, "squareWorker" if kind=="q4" else "dispatchLoop")
        if unit=="execution_ownership" and kind=="q4":
            text=once(text,"c->length++;", 'c->length++; uint64_t job; memcpy(&job,c->bytes+at*c->width,8); '
                      'mark("channelReady",job,c->length);')
            text=once(text,"c->length--;", 'c->length--; uint64_t job; memcpy(&job,dst,8); '
                      'mark("channelTaken",job,c->length);')
            for name,end in [("channel_send","Channel *c=atomic_load(slot);"),
                             ("channel_receive","Channel *c=atomic_load(slot);"),
                             ("resource_release","Ticket *t=load_owner(place);")]:
                begin=text.index("uint64_t aura_exec_"+name+"(")
                pos=text.index(end,begin)
                text=text[:pos]+f'mark("{name}Begin",0,0); '+text[pos:]
            text=once(text,"return result==0 ? OK : MISUSE;",'mark("resource_releaseEnd",result,0); return result==0 ? OK : MISUSE;')
        src=work/(unit+".c")
        src.write_text(locks(text,unit=="execution_regions"))
        flags=manifest["ccFlags" if unit=="execution_regions" else "workerCCFlags"]
        objects[obj]=work/obj
        command("cc",*flags,"-I",RUNTIME,"-I",HERE,src,"-o",objects[obj])
    (work/"abi.c").write_text(wrapped)
    for src in (work/"abi.c",HERE/"q4_probe.c"):
        target=work/(src.stem+".o")
        command("cc",*manifest["workerCCFlags"],"-I",HERE,src,"-o",target)
        objects[src.stem]=target
    command("cc",*manifest["ldFlags"],*objects.values(),"-o",work/"diagnostic")
    return {"stockSHA256":sha(image),"diagnosticSHA256":sha(work/"diagnostic"),
            "identicalUninstrumentedRelink":True}
