"""Rebuild and qualify the original twelve hosted programs with independently pinned observations."""
from w5.tests.program_cases import CASES
from w6.acceptance import observations
from w6.common import ROOT,need,parse,sha
from w6.evidence import publish
from w6.provenance import trust
from .runner import HERE,qualify


def run():
    base=trust()
    rows={}
    for name,(code,data,errors,scope) in CASES.items():
        source=ROOT/"w5/examples"/(name+".cj1")
        exe=HERE/"artifacts/history"/name/"program"
        r=qualify(source,exe,expected=dict(exitCode=code,stdoutHex=data.hex(),stderrHex=""),baseline=base)
        row={k:r.get(k) for k in ("status","diagnostics","revision","root","buildID","artifactHash","validationID")}
        if r["status"]=="Accepted":
            archived=ROOT/"w5/artifacts/programs"/name/name
            need(exe.read_bytes()==archived.read_bytes(),"HistoricalRebuild",name)
            row["equalsHistoricalELF"]=True
            if name=="L-external":row["hostModes"]=observations(exe,parse(source.read_bytes()))
        print(name,row["status"],row["diagnostics"],flush=True)
        rows[name]=row
    report={"status":"Accepted" if len(rows)==12 and all(r["status"]=="Accepted" for r in rows.values()) else "Rejected",
            "rows":rows,"baseline":base}
    publish(HERE/"results/historical.json",report)
    return report


if __name__=="__main__":
    raise SystemExit(0 if run()["status"]=="Accepted" else 1)

