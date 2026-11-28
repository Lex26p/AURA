"""Static ownership transfer edges for the generic-ownership/1 flow profile."""
OPERATIONS={"lease.observe","lease.new","lease.id","lease.value","lease.provider","vec.new",
            "vec.len","vec.borrow","loan.end","move","drop"}
TERMS={"vec.push","vec.take","vec.remove","unpack"}


def kind(body,t,needed):
    if body.p.layouts[t]["kind"] not in needed:
        body.error("InvalidOwnershipType",expected=sorted(needed),actual=t)


def admit(body):
    body.p.ownership_profile()
    body.effect(["allocation"])


def operation(body,op):
    tag=op["op"]
    admit(body)
    if tag=="lease.observe":
        body.effect(["output"])
        return "Unit"
    if tag=="lease.new":
        for k in ("provider","value"): body.expect(body.use(op[k]),"U32")
        return body.typed({"lease":"mapping"})
    if tag.startswith("lease."):
        kind(body,body.use(op["source"]),{"lease"})
        return "U32"
    if tag=="vec.new":
        t=body.typed(op["type"]); kind(body,t,{"vec"})
        for k in ("capacity","limit"): body.expect(body.use(op[k]),"U32")
        return t
    if tag=="vec.len":
        kind(body,body.use(op["source"]),{"vec","loan"})
        return "U32"
    if tag=="vec.borrow":
        owner=op["source"]
        t=body.use(owner); kind(body,t,{"vec"})
        body.loans[op["id"]]=owner
        return body.p.loan(t)
    if tag=="loan.end":
        t=body.use(op["source"]); kind(body,t,{"loan"})
        if op["source"] not in body.loans:
            body.error("UseAfterMove",resource=op["source"])
        del body.loans[op["source"]]
        body.live.remove(op["source"])
        return "Unit"
    t=body.use(op["value"])
    if body.p.layouts[t]["kind"]=="loan":
        body.error("BorrowEscape",resource=op["value"])
    body.use(op["value"],consume=True)
    return t if tag=="move" else "Unit"


def terminator(body,term):
    tag=term["op"]
    source=term["source"]
    t=body.use(source)
    if tag=="unpack":
        body.p.ownership_profile()
        layout=body.p.layouts[t]
        kind(body,t,{"record"})
        body.use(source,consume=True)
        fields=[("$field."+f["id"],f["type"]) for f in layout["fields"]]
        body.edge(term["to"],fields)
        return
    admit(body); kind(body,t,{"vec"})
    if source in body.loans.values(): body.error("BorrowConflict",resource=source)
    elem=body.p.layouts[t]["element"]
    if tag=="vec.push":
        v=term["value"]
        actual=body.use(v)
        if body.p.layouts[actual]["kind"]=="loan": body.error("DepositOfLoan",resource=v)
        body.expect(actual,elem)
        # The runtime commits the slot and length only on the ok edge.
        before=body.live.copy()
        body.use(v,consume=True)
        body.edge(term["ok"])
        body.live=before
        body.edge(term["error"])
    else:
        transfer=[("$value",elem)] if tag=="vec.take" else []
        body.edge(term["ok"],transfer)
        body.edge(term["error"])
