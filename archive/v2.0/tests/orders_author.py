"""Reconstruct the AI-authored parallel application and its admission through the broker."""
import json
from pathlib import Path
import re
import sys
import tempfile

from stand import ROOT, Project, require


if __name__=="__main__":
    exe=Path(sys.argv[1]).resolve(strict=True)
    suffix=exe.suffix
    db=Path(sys.argv[2]).resolve() if len(sys.argv)>2 else exe.parent/"adapters"/("aura-record-db"+suffix)
    file=Path(sys.argv[3]).resolve() if len(sys.argv)>3 else exe.parent/"adapters"/("aura-file-reader"+suffix)
    rows=[json.loads(s) for s in (ROOT/"evidence/ai/author.jsonl").read_text(encoding="utf-8").splitlines()]
    require(rows[0]["actor"]=="owner" and rows[0]["action"]=="OPEN","missing owner task")
    opened=json.loads(rows[0]["result"])
    with tempfile.TemporaryDirectory(prefix="aura20-design-") as work:
        p=Project(exe,Path(work))
        p.run("init-empty",ROOT/"demo/orders-template.json")
        p.register(file,ROOT/"demo/file-manifest.json",timeout=5000)
        p.register(db,ROOT/"demo/db-manifest.json",timeout=5000)
        p.run("session","design",opened["provider"],opened["goal"])
        with p.broker("design") as ai:
            for i,row in enumerate(rows[1:-1],1):
                require(row["actor"]==opened["provider"],"unexpected author")
                actual=ai(row["action"])
                require(actual==row["result"].rstrip("\n"),f"broker divergence at action {i}: {row['action'][:45]}")
            require(any(row["action"]=="CATALOG" and set(json.loads(row["result"]))=={"file-v1","record-db-v1"}
                        for row in rows),"missing discovery")
            require(any(row["action"].startswith("PLAN ") and row["result"].startswith("draft=") for row in rows),
                    "missing AI-authored parallel application")
            status=ai("STATUS")
            require(ai("ACCESS")=="[]","live authority during design")
            for request in ('PLAN {"workers":128}',"GRANT R1 inventory {}","ADMIT me R1"):
                require(ai(request).startswith("DENIED") and ai("STATUS")==status,"owner boundary violation")
        final=rows[-1]
        identity=re.fullmatch("ADMIT ([a-f0-9]{64})",final["action"])[1]
        require(final["actor"]=="owner" and final["result"]=="R1","missing owner admission")
        require("accepted=R1" in p.run("admit","design",identity,"R1"),"candidate differs")
        require(p.data("inspect","R1")==json.loads((ROOT/"demo/orders.json").read_bytes()),"accepted model differs")
        print(f"PASS 13 live AI design: {len(rows)-2} broker requests reconstructed; candidate {identity}")
