"""Rebuild the admitted R1 by replaying a real AI's native broker calls on this platform."""
import json
from pathlib import Path
import re
import tempfile
from stand import ROOT, Project, arguments, require


if __name__=="__main__":
    args=arguments(__doc__)
    rows=[json.loads(line) for line in (ROOT/"evidence/ai/author.jsonl").read_text("utf-8").splitlines()]
    require(rows[0]["actor"]=="owner" and rows[0]["action"]=="OPEN","expected owner opening")
    opened=json.loads(rows[0]["result"])
    with tempfile.TemporaryDirectory(prefix="aura19-author-") as folder:
        p=Project(args.exe,Path(folder))
        p.run("init-empty",ROOT/"demo/archive-template.json")
        p.register(args.file,ROOT/"demo/file-manifest.json")
        p.register(args.db,ROOT/"demo/db-manifest.json")
        p.run("session","author",opened["provider"],opened["goal"])
        with p.broker("author") as ai:
            for n,row in enumerate(rows[1:-1],2):
                require(row["actor"]==opened["provider"],"unknown transcript actor")
                result=ai(row["action"])
                require(result==row["result"].rstrip("\n"),f"transcript divergence at {n}: {row['action'][:45]}")
            linked={r["action"].split()[1] for r in rows if r["action"].startswith("LINK ") and
                    r["result"].startswith("draft=")}
            require(linked=={"source","writer","lookup","size","reader"},"missing discovered binding")
            require(any(r["action"]=="CATALOG" and set(json.loads(r["result"]))=={"file-v1","record-db-v1"}
                        for r in rows),"catalog was not discovered")
            require(ai("ACCESS")=="[]","physical access during design")
            for denied in ("REGISTER worker", "GRANT R1 writer {}", "DISPATCH day 1",
                           'LINK source {"adapter":"unknown","operation":"write"}'):
                require(ai(denied).startswith("DENIED"),"provider changed authority")
        final=rows[-1]
        require(final["actor"]=="owner" and final["result"]=="R1","missing owner admission")
        identity=re.fullmatch("ADMIT ([a-f0-9]{64})",final["action"])[1]
        require(p.run("admit","author",identity,"R1").startswith("accepted=R1"),"candidate hash differs")
        require(p.data("inspect","R1")==json.loads((ROOT/"demo/archive.json").read_bytes()),"published model differs")
        print(f"PASS 14 actual AI discovery and authorship replayed: {len(rows)-2} calls, R1 candidate={identity}")
