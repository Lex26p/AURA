"""Exercise real argument parsing, content-addressed lookup and the pinned non-hosted relay."""
import contextlib
import io
import sys
import tempfile
from pathlib import Path
from . import __name__ as _package
from w6.cli import main
from w6.common import ROOT,BASE,need,parse,sha,wire
from w6.evidence import publish
from w6.ir import check

PINS=[
    "fda2e7be98e9307f195f5f66ee2d6637fc87c950021398e4136dae79471d3dea",
    "c4efc832f5044b52fad485095b5958630f765e12c775451eeb46b818eb93533f",
    "a2eb7a65e38b4087ca461184be0b6b6effcdb19c05bb092689fd33403f03f262",
    "040ddd40304ebe2201225ae2aed7bc64001a26238ce49913eb9a6f6a4460e289",
    "281ab943e98d1e74636b38d170521de9b461cd9dcc7eec3967b6eb536c98cd5a"]


def run():
    pkg=parse((ROOT/"w2/examples/relay.cj1").read_bytes())
    data={"sources.json":wire([pkg])}
    m=dict(zip(("revision","root","sirHash","oirHash","mirHash"),["sha256:"+v for v in PINS]))
    m.update(project="relay",sourceHash=sha(data["sources.json"]))
    for key,folder in (("sir","w2"),("oir","w3"),("mir","w4")):
        data["module."+key]=(ROOT/folder/"examples"/("relay."+key)).read_bytes()
    relay={s:check(s,[pkg],data,m) for s in ("frontend","sir","oir","mir")}
    publish(BASE/"results/baseline-relay.json",{"status":"Accepted","pinned":m,"checks":relay})
    rows=[]
    src=ROOT/"w5/examples/A-hello.cj1"
    art=ROOT/"w5/artifacts/programs/A-hello"
    build=art/"A-hello.build"
    with tempfile.TemporaryDirectory(prefix="w6-endpoints-") as directory:
        def invoke(args,want):
            argv=["w6/aura","validate",*map(str,args),"--store",directory]
            saved=sys.argv
            try:
                sys.argv=argv
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    rc=main()
            finally:
                sys.argv=saved
            r=parse(output.getvalue())
            need(rc=={"Accepted":0,"Rejected":1,"Unknown":2}[want] and r["status"]==want,"CLIResult",[argv,rc,r.get("diagnostics")])
            rows.append({"arguments":[str(x).replace(str(ROOT)+"/","").replace(directory,"<temp>") for x in args],
                         "exit":rc,"status":r["status"],"validationID":r.get("validationID"),"diagnostics":r.get("diagnostics")})
            return r
        generated=invoke(["--generate","core0","--seed","91","--output",Path(directory)/"demo.cj1"],"Accepted")
        need(generated["sourceHash"]==sha((Path(directory)/"demo.cj1").read_bytes()),"CLIGeneration","published source")
        for stage,name in (("frontend","sources.json"),("sir","module.sir"),("oir","module.oir"),("mir","module.mir"),
                           ("assembly","module.s"),("object","module.o")):
            invoke(["--stage",stage,build/name,"--source",src],"Accepted")
        invoke(["--stage","elf",art/"A-hello","--source",src],"Accepted")
        record=invoke(["--full",src],"Accepted")
        result=invoke(["--report",record["validationID"]],"Accepted")
        need(result==record,"ReportLookup","full content")
        invoke(["--stage","mir",build/"module.oir","--source",src],"Rejected")
        invoke([Path(directory)/"missing.manifest.json"],"Unknown")
    publish(BASE/"results/endpoints.json",{"status":"Accepted","cases":rows})
    print("Accepted",len(rows),flush=True)


if __name__=="__main__":
    run()

