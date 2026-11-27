"""Mod/1 qualification sources. Calls with identical display names have distinct stable routes."""
from copy import deepcopy
from w1.wire import cj1
from w2.tests import programs as c


def seal(p, change=None, parent=None):
    for m in p["modules"]:
        row = next(r for r in p["snapshot"]["records"] if r["id"] == m["id"])
        row["hash"] = cj1.module_hash(p["project"]["id"], m)
    p["revision"]["root"] = cj1.digest("root", p["snapshot"])
    if change is not None:
        p["revision"]["changeID"] = change
    if parent is not None:
        p["revision"]["parents"] = [parent]
    p["revisionID"] = cj1.digest("revision", p["revision"])
    return cj1.decode(cj1.encode(p))


def chain(modules, *, external=False):
    pid = "w7external" if external else "w7chain" + str(modules)
    leaf_pid = "w7provider" if external else pid
    hidden = c.linear("secret",[],"U8",[],c.ret({"u8":71}))
    hidden.update(visibility="private",name="value")
    value = c.linear("read",[],"U8",[c.call("getPrivate","secret")],c.ret(c.v("getPrivate")))
    value["name"] = "value"
    leaf = c.mod("leaf",[hidden,value],exports=["read"])
    provider, owner = leaf, leaf_pid
    middle = None
    if modules == 3:
        via = c.linear("forward",[],"U8",[c.call("fromLeaf","b.read",imported=True)],c.ret(c.v("fromLeaf")))
        via["name"] = "value"
        middle = c.mod("middle",[via],exports=["forward"],imports=[c.link(owner,leaf,"read")])
        provider, owner = middle, pid
    export = provider["exports"][0]["target"]
    run = c.linear("run",[],"U8",[c.call("received","b."+export,imported=True),
                    c.n("packet","result.ok","U8.Overflow",c.v("received")),
                    c.n("visible","port.emit034",c.v("packet"))],c.ret(c.v("received")),
                    effects=[{"kind":"Emit","port":"stdout"}])
    run["name"] = "value"
    app = c.mod("app",[run],imports=[c.link(owner,provider,export)])
    p = c.package(pid,[app,*([middle] if middle else []),*([] if external else [leaf])],ports=["stdout034/1"])
    if not external:
        return None,seal(p)
    lib = c.package(leaf_pid,[leaf],owner="leaf",entry="read")
    imp = (middle or app)["imports"][0]
    imp["dependency"] = "lib"
    p["snapshot"]["locks"] = [{"dependency":"lib","project":leaf_pid,"module":"leaf","revision":lib["revisionID"],
                               "slot":imp["slot"],"view":imp["view"],"interface":imp["interface"]}]
    return seal(lib),seal(p)


def mutated(case):
    _, p = chain(3)
    mods = {m["id"]:m for m in p["modules"]}
    app, middle, leaf = (mods[k] for k in ("app","middle","leaf"))
    funcs = {f["id"]:f for m in p["modules"] for f in m["definitions"]}
    if case == "without-import":
        app["imports"] = []
    elif case == "transitive-only":
        app["definitions"][0]["body"]["blocks"][0]["operations"][0]["args"][0] = {"binding":"b.read"}
    elif case == "private-export":
        leaf["exports"][0]["target"] = "secret"
    elif case == "stale-defid":
        middle["imports"][0]["expected"]["def"] = "secret"
    elif case == "closed-slot":
        middle["imports"][0]["slot"] = "s.hidden"
    elif case == "arg-signature":
        funcs["forward"]["body"]["blocks"][0]["operations"][0]["args"][-1] = [{"u8":1}]
    elif case == "argument-type":
        funcs["secret"]["body"]["contract"]["parameters"] = [c.param("amount","U8")]
        funcs["read"]["body"]["blocks"][0]["operations"][0]["args"][-1] = [{"bool":True}]
    elif case == "public-contract":
        funcs["read"]["body"]["contract"]["result"] = "U32"
    elif case == "cycle":
        leaf["imports"].append(c.link(p["project"]["id"], middle, "forward"))
    elif case == "wrong-kind":
        secret = funcs["secret"]
        del secret["body"]
        secret.update(kind="static",type="U8",initial={"u8":71})
    else:
        raise ValueError(case)
    return seal(deepcopy(p))
