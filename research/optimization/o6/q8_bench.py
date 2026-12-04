"""Measure the five-operation R19 Q8 edit through the shipping aura-ai wire.

A reads full summaries, B reads fields and bounded pages, C repeats two B
requests. Every full route derives the same patch from its observed inputs.
The paired series isolates the four read requests. The diagnostic prefix
isolates the repeated address/validation requests shared by B and C.
"""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic_ns

from q8_fixture import BASE, EVIDENCE, HERE, OUT, ROOT, SEED, backup, canonical, capture, digest, load, prepare, save, sha

sys.path.insert(0,str(HERE.parent/"o2"))
from bench import group_root, measure, words


def setup_observer(temp,exec_attempts):
    hooks=temp/"hooks"
    hooks.mkdir()
    shutil.copyfile(HERE/"q8_observer.py",hooks/"sitecustomize.py")
    shutil.copyfile(HERE.parent/"o2/observer/sitecustomize.py",hooks/"stages.py")
    exe=temp/"observe"
    source=(HERE.parent/"o2/observe-linux.c").read_text()
    # Extend the existing Linux probe at two fixed collection sites. Files are
    # identified by device+inode, including repeated opens through other paths.
    injections={
        "static void fail(":'''struct identity { dev_t device; ino_t inode; };
static struct identity *files;
static size_t unique_files;
static uint64_t failed_execs;
static void remember(const struct stat *s) {
    for (size_t i=0;i<unique_files;i++)
        if (files[i].device==s->st_dev && files[i].inode==s->st_ino) return;
    struct identity *larger=realloc(files,(unique_files+1)*sizeof *files);
    if (!larger) { perror("file identities"); exit(125); }
    files=larger; files[unique_files++]=(struct identity){s->st_dev,s->st_ino};
}
static void fail(''',
        "if (!stat(name,&st)) return S_ISREG(st.st_mode);":
            "if (!stat(name,&st)) { if (S_ISREG(st.st_mode)) remember(&st); return S_ISREG(st.st_mode); }",
        "ON_READ(SYS_read),":"ON_READ(SYS_execve), ON_READ(SYS_execveat), ON_READ(SYS_read),",
        "if (event == PTRACE_EVENT_EXEC) tool_exec(p);":
            "if (event == PTRACE_EVENT_EXEC) { tool_exec(p); p->pending=0; }",
        "p->pending = on_regular(pid,fd) ? (transfer ? 2 : 1) : 0;":
            "p->pending = regs.orig_rax==SYS_execve || regs.orig_rax==SYS_execveat ? 3 : "
            "(on_regular(pid,fd) ? (transfer ? 2 : 1) : 0);",
        "if ((long)regs.rax >= 0) {":"if (p->pending==3) { failed_execs += (long)regs.rax<0; } "
            "else if ((long)regs.rax >= 0) {",
        'fprintf(file,"{':r'''fprintf(file,"{\"regularFilesAccessed\":%zu,\"processExecs\":%llu,\"failedExecs\":%llu,",
            unique_files,(unsigned long long)(execs[OTHER]+execs[AS]+execs[LD]),(unsigned long long)failed_execs);
    fprintf(file,"'''}
    if not exec_attempts:
        for key in ("ON_READ(SYS_read),","if (event == PTRACE_EVENT_EXEC) tool_exec(p);",
                    "p->pending = on_regular(pid,fd) ? (transfer ? 2 : 1) : 0;","if ((long)regs.rax >= 0) {"):
            del injections[key]
        injections["static void fail("]=injections["static void fail("].replace("static uint64_t failed_execs;\n","")
        injections['fprintf(file,"{']=r'''fprintf(file,"{\"regularFilesAccessed\":%zu,\"processExecs\":%llu,",
            unique_files,(unsigned long long)(execs[OTHER]+execs[AS]+execs[LD]));
    fprintf(file,"'''
    for old,new in injections.items():
        if source.count(old)!=1:
            raise ValueError("unexpected Linux observation site: "+old)
        source=source.replace(old,new)
    native=temp/"files.c"
    native.write_text(source)
    subprocess.run(["cc","-O2","-Wall","-Wextra","-Werror",native,"-o",exe],check=True)
    return hooks,exe


def command(cgroup,store,request,hooks=None):
    cmd=["sh",str(ROOT/"aura-ai"),"--workspace",str(store)]
    trace_result={}
    with TemporaryDirectory(prefix="aura-o6-sample-") as tmp:
        trace=Path(tmp)
        if hooks:
            hook,exe=hooks
            cmd=[str(exe),str(trace/"kernel.json"),"env","PYTHONPATH="+str(hook),
                 "AURA_O2_TRACE_DIR="+str(trace),*cmd]
        response,metrics=measure(cgroup,cmd,request,None)
        if hooks:
            from q8_observer_result import summarize
            trace_result=summarize(trace)
    return response,metrics,trace_result


def trial(cgroup,store,mode,spec,hooks=None,short=False,through_validate=False):
    base=spec["baseRevision"]
    measurements=[]
    started=monotonic_ns()
    def ask(label,action,**params):
        request={"action":action,**params}
        begin=monotonic_ns()
        reply,usage,diag=command(cgroup,store,request,hooks)
        result=reply["result"]
        measurement={"operation":action,"label":label,"request":request,"revision":reply["revision"],
                     "driver":usage,"responseBytes":reply.pop("_wireBytes"),"clientRoundTripNs":monotonic_ns()-begin}
        if diag:
            measurement["diagnostic"]=diag
        if "analysis" in result:
            measurement["analysis"]=result["analysis"]
        if "incremental" in result:
            measurement["incremental"]=result["incremental"]
        measurements.append(measurement)
        print("observed" if hooks else "ordinary",label,round(usage["wallNs"]/1e9,3),flush=True)
        return reply
    narrow=mode!="A"
    inspect_args={"kind":"function","fields":["name","id"]} if narrow else {}
    inspect=ask("inspect","Inspect",revision=base,**inspect_args)["result"]
    assert inspect["project"]==spec["project"]
    supplier,=[r["id"] for r in inspect["items"] if r["name"]=="sumValues" and (narrow or r["kind"]=="function")]
    caller,=[r["id"] for r in inspect["items"] if r["name"]=="main" and (narrow or r["kind"]=="function")]
    assert (caller,supplier)==(spec["caller"],spec["supplier"])
    args={"fields":["id","hash","definition"],"limit":1} if narrow else {}
    uses=ask("calls","Query",revision=base,relation="calls",id=supplier,**args)["result"]
    call,=uses["items"]
    assert uses["total"]==1 and call["definition"]==caller
    args={"name":"+","fields":["id","name"],"limit":1} if narrow else {}
    ops=ask("supplierOps","Query",revision=base,relation="operations",id=supplier,**args)["result"]
    plus,=[r for r in ops["items"] if r["name"]=="+"]
    if narrow:
        assert ops["total"]==1
    read_args={"fields":["definition","id"]} if narrow else {}
    def read_call(label):
        projection=ask(label,"Get",revision=base,id=call["id"],**read_args)["result"]["item"]
        assert projection["definition"]==caller and projection["id"]==call["id"]
        return projection
    projection=read_call("call")
    if mode=="C":
        assert read_call("callAgain")==projection
    proposal=load(SEED/"change.json")["changes"]
    proposal[0]["target"]=inspect["project"]
    proposal[3].update(target=call["id"],expect={"hash":call["hash"]})
    proposal[4]["target"]=plus["id"]
    assert proposal==spec["changes"]
    if short:
        return {"rows":measurements}
    req={"baseRevision":base,"changes":proposal}
    preview=ask("validate","Validate",**req)
    assert preview["revision"]==base and not preview["result"]["published"]
    if mode=="C":
        again=ask("validateAgain","Validate",**req)
        assert again==preview
    if through_validate:
        return {"rows":measurements,"R":base,"proposal":digest(canonical(proposal))}
    patch=ask("patch","Patch",**req,compareFull=True,reason=spec["reason"])
    revision=patch["revision"]
    delta=ask("diff","Diff",fromRevision=base,toRevision=revision,limit=1000)
    history=ask("history","History",revision=revision)
    assert [r["revision"] for r in history["result"]["items"]]==[revision,base]
    build=ask("build","Build",revision=revision,compareFull=True)["result"]
    verified=ask("verify","Verify",revision=revision)["result"]
    done=monotonic_ns()
    current=store/"current"
    assert patch["result"]["incremental"]["reference"]["identical"] and build["incremental"]["reference"]["identical"]
    elf=sha(current/"program")
    assert verified["artifactHash"]==build["artifactHash"]==patch["result"]["artifactHash"]==elf
    data=[3,(1<<64)-1,2,5,1,7,2,3]
    original=words(store/"revisions"/base[7:]/"program",data)
    edited=words(current/"program",data)
    assert (original,edited)==([0,2,1,7,2,8],[0,2,1,8,2,10])
    return {"rows":measurements,"elapsedNs":done-started,"R":base,"edited":revision,"elf":elf,
            "buildID":verified["buildID"],"input":data,"originalWords":original,"editedWords":edited,
            "diff":delta["result"]["summary"],"proposal":digest(canonical(proposal))}


def capture_wire():
    # O2's ordinary cgroup sampler reads stdout once from a temporary regular
    # file. Expose its exact byte count without modifying the measured command.
    import bench
    original=bench.json
    class MeasuredJSON:
        @staticmethod
        def loads(raw):
            response=original.loads(raw)
            response["_wireBytes"]=len(raw)
            return response
        dumps=staticmethod(original.dumps)
    bench.json=MeasuredJSON


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("variant",choices=("base","candidate"))
    cli.add_argument("series",choices=("ordinary","diagnostic","paired","warmup","diagnostic-prefix"))
    cli.add_argument("modes",nargs="*",default=[])
    cli.add_argument("--append",action="store_true",help="append new ordinary modes to the specified matching receipt")
    cli.add_argument("--output",type=Path,help="read/write the receipt here and leave published products in place")
    args=cli.parse_args()
    spec=prepare()
    if args.variant=="candidate" and args.series=="ordinary" and not (args.append or args.output):
        capture(SEED/"workspace/current","original",args.variant)
    capture_wire()
    cg=group_root()
    cpus=sorted(os.sched_getaffinity(0))[:2]
    os.sched_setaffinity(0,cpus)
    with TemporaryDirectory(prefix="aura-o6-tools-") as tmp:
        count_exec_attempts=args.series=="diagnostic-prefix" or args.variant=="candidate"
        hooks=setup_observer(Path(tmp),count_exec_attempts) if args.series.startswith("diagnostic") else None
        if args.series=="paired":
            modes=list("AAAAABBAAB")  # first A/A pair is warmup, then A/A, AB, BA, AB.
        elif args.series=="diagnostic-prefix":
            modes=["C"]  # B is the same prefix without the two repeated requests.
        else:
            modes=args.modes or (list("ABC") if args.series!="warmup" else ["A"])
        result={"format":"AURA.O6.Q8Measurements/1","baseline":BASE,"variant":args.variant,"series":args.series,
                "cpus":cpus,"python":platform.python_version(),"kernel":platform.release(),
                "compilerSources":{p.name:sha(p) for p in sorted((ROOT/"native/core1-compiler").glob("ai_*.py"))},
                "seed":spec,"runs":[]}
        destination=args.output or EVIDENCE/f"o6-{args.variant}-{args.series}.json"
        destination.parent.mkdir(exist_ok=True,parents=True)
        if args.append:
            if args.series!="ordinary" or not args.modes:
                cli.error("--append requires explicit new ordinary modes")
            previous=load(destination)
            previous_runs=previous.pop("runs")
            if previous!={k:v for k,v in result.items() if k!="runs"}:
                raise ValueError("existing measurement inputs, host or compiler differ")
            seen={r["mode"] for r in previous_runs}
            if seen.intersection(modes) or len(set(modes))!=len(modes):
                raise ValueError("duplicate ordinary mode")
            result["runs"]=previous_runs
        for i,mode in enumerate(modes):
            assert mode in "ABC"
            with TemporaryDirectory(prefix="aura-o6-case-") as fresh:
                store=Path(fresh)/(args.variant+"-published" if args.series=="warmup" else "workspace")
                shutil.copytree(SEED/"workspace",store,symlinks=True)
                measured=trial(cg,store,mode,spec,hooks,short=args.series=="paired",
                               through_validate=args.series=="diagnostic-prefix")
                if args.series=="warmup" and not args.output:
                    capture(store/"current","edited",args.variant)
                    backup(store,OUT/(args.variant+"-published.tar.gz"))
                elif args.variant=="candidate" and args.series=="ordinary" and i==0 and not (args.append or args.output):
                    capture(store/"current","edited",args.variant)
                row={"mode":mode,**measured}
                result["runs"].append(row)
                save(destination,result)
                print(args.series,i,mode,sum(r["driver"]["wallNs"] for r in row["rows"])/1e9,
                      measured.get("edited","projection"),flush=True)


if __name__=="__main__":
    main()
