"""Derive comparable Q8 totals and paired reading costs from completed wire runs."""
from statistics import median

from q8_fixture import BASE, EVIDENCE, load, save


def spread(values):
    return {"n":len(values),"min":min(values),"median":median(values),"max":max(values)}


def summarize(variant):
    def series(name):
        doc=load(EVIDENCE/f"o6-{variant}-{name}.json")
        assert doc["baseline"]==BASE and doc["variant"]==variant
        return doc["runs"]
    ordinary=series("ordinary")
    expected={"originalWords":[0,2,1,7,2,8],"editedWords":[0,2,1,8,2,10]}
    routes={}
    for run in ordinary:
        assert all(run[k]==v for k,v in expected.items())
        assert run["mode"] not in routes
        rows=run["rows"]
        actions=[row["operation"] for row in rows]
        assert actions==(["Inspect","Query","Query","Get"]+
                         (["Get","Validate"] if run["mode"]=="C" else [])+
                         ["Validate","Patch","Diff","History","Build","Verify"])
        assert all(row["revision"]==run["R"] for row in rows[:actions.index("Patch")])
        assert all(row["revision"]==run["edited"] for row in rows[actions.index("Patch"):])
        grouped={}
        for action in dict.fromkeys(actions):
            members=[row for row in rows if row["operation"]==action]
            grouped[action]={"requests":len(members),"wireBytes":sum(x["responseBytes"] for x in members),
                             "wallNs":sum(x["driver"]["wallNs"] for x in members),
                             "cpuUs":sum(x["driver"]["cpuUs"] for x in members),
                             "maxSampledRss":max(x["driver"]["rssPeakSampleBytes"] for x in members)}
        routes[run["mode"]]={"clientNs":run["elapsedNs"],"requests":len(rows),"R":run["R"],"edited":run["edited"],
                             "intent":run["proposal"],"elf":run["elf"],"diff":run["diff"],"actions":grouped,
                             "wireBytes":sum(r["wireBytes"] for r in grouped.values()),
                             "driverNs":sum(r["wallNs"] for r in grouped.values()),
                             "cpuUs":sum(r["cpuUs"] for r in grouped.values()),
                             "maxSampledRss":max(r["maxSampledRss"] for r in grouped.values())}
    assert set(routes)=={"A","B","C"},"incomplete ordinary measurement series"
    paired=series("paired")
    assert "".join(r["mode"] for r in paired)=="AAAAABBAAB"
    def totals(run):
        return {"driverNs":sum(row["driver"]["wallNs"] for row in run["rows"]),
                "cpuUs":sum(row["driver"]["cpuUs"] for row in run["rows"]),
                "wireBytes":sum(row["responseBytes"] for row in run["rows"])}
    aa=[totals(v) for v in paired[2:4]]
    # The first two runs warm the reader; the next two measure A/A.
    # Each remaining pair contains a full and a narrow read in AB/BA order.
    pairs=[]
    for offset in (4,6,8):
        full,narrow=sorted(paired[offset:offset+2],key=lambda r:r["mode"])
        assert full["mode"]=="A" and narrow["mode"]=="B"
        pairs.append((totals(full),totals(narrow)))
    return {"routes":routes,"pairedReads":{k:{"AAsecondMinusFirst":aa[1][k]-aa[0][k],
            "full":spread([a[k] for a,b in pairs]),"addressed":spread([b[k] for a,b in pairs]),
            "addressedMinusFull":spread([b[k]-a[k] for a,b in pairs])} for k in aa[0]}}


def comparison():
    sides={v:summarize(v) for v in ("base","candidate")}
    runs=[r for side in sides.values() for r in side["routes"].values()]
    assert all({k:r[k] for k in ("R","edited","intent","elf","diff")}==
               {k:runs[0][k] for k in ("R","edited","intent","elf","diff")} for r in runs)
    views={v:load(EVIDENCE/f"o6-get-{v}.json") for v in sides}
    assert views["base"]["revision"]==views["candidate"]["revision"]==runs[0]["R"]
    before,after=(views[v]["probes"] for v in sides)
    assert before.keys()==after.keys() and before["indexPart"]["readSourcesCalls"]==1
    assert after["indexPart"]["readSourcesCalls"]==0 and not after["indexPart"]["cj1Bytes"]
    for name,a in before.items():
        b=after[name]
        assert (a["value"],a["stdoutBytes"],a["projection"])==(b["value"],b["stdoutBytes"],b["projection"])
    return {"format":"AURA.O6.Comparison/1","baseline":BASE,**sides}


if __name__=="__main__":
    save(EVIDENCE/"o6-comparison.json",comparison())
    print("Verified ordinary routes, identical edit, A/A and three paired reading comparisons.")
