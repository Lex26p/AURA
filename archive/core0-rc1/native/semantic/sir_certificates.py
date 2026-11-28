"""Core0 checks for composition of the submitted abstract memory certificate."""
from . import abi
from .common import Fn, at, get, key, size
from .sir_source import indices
from .sir_validation import check, hash_pair, insist, same


PREVIOUS = 1_750_001


def contains():
    f = Fn("svContains",("rows","needle"))
    with indices(f,size(f,"rows")):
        hit, skip = f.new("hit"), f.new("skip")
        f.branch(f.ne(f.call("jEqual",at(f,"rows","i"),"needle"),0),hit,skip)
        f.label(hit)
        f.ret(1)
        f.label(skip)
    f.ret(0)
    return f.done()


def right():
    f = Fn("svRight",("right","live","blame"))
    skip, valid = f.new("invalidRight"),f.new("liveRight")
    f.branch(f.ne(get(f,"right","invalid"),0),skip,valid)
    f.label(valid)
    f.set("via",get(f,"right","via"))
    insist(f,f.eq(f.call("jKind","via"),abi.ARRAY),"blame")
    with indices(f,size(f,"via")):
        insist(f,f.ne(f.call("jGet","live",at(f,"via","i")),0),"blame")
    f.label(skip)
    f.ret(0)
    return f.done()


def state():
    f = Fn("svState",("state","blame"))
    f.set("live",f.call("jObj"))
    f.set("loans",get(f,"state","loans"))
    insist(f,f.eq(f.call("jKind","loans"),abi.ARRAY),"blame")
    with indices(f,size(f,"loans")):
        f.set("loan",at(f,"loans","i"))
        f.set("name",get(f,"loan","id"))
        f.set("via",get(f,get(f,"loan","right"),"via"))
        f.set("n",size(f,"via"))
        insist(f,f.ne("n",0),"blame")
        insist(f,f.eq(f.call("jGet","live","name"),0),"blame")
        same(f,at(f,"via",f.sub("n",1)),"name","blame")
        with indices(f,f.sub("n",1),"parent"):
            insist(f,f.ne(f.call("jGet","live",at(f,"via","parent")),0),"blame")
        f.call("jPut","live","name",1)
    f.set("rights",get(f,"state","rights"))
    with indices(f,size(f,"rights"),"r"):
        name = f.call("jKey","rights","r")
        check(f,"svRight",f.call("jGet","rights",name),"live","blame")
    f.set("stored",get(f,"state","storedRefs"))
    with indices(f,size(f,"stored"),"s"):
        check(f,"svRight",get(f,at(f,"stored","s"),"right"),"live","blame")
    f.ret(0)
    return f.done()


def states():
    f = Fn("svStates",("states","blame"))
    insist(f,f.eq(f.call("jKind","states"),abi.OBJECT),"blame")
    with indices(f,size(f,"states")):
        f.set("hash",f.call("jKey","states","i"))
        f.set("value",f.call("jGet","states","hash"))
        hash_pair(f,"hash",f.call("jDigest",key("memory-state"),"value"))
        check(f,"svState","value","blame")
    f.ret(0)
    return f.done()


def point():
    f = Fn("svPoint",("node","states","feasible","blame"))
    f.set("point",get(f,"node","memory"))
    dead, active = f.new("dead"),f.new("feasible")
    f.branch(f.eq("feasible",0),dead,active)
    f.label(dead)
    same(f,"point",1,"blame")
    f.ret(0)
    f.label(active)
    same(f,get(f,"point","before"),f.rd(PREVIOUS),"blame")
    for field in ("before","after"):
        f.set("rows",get(f,"point",field))
        insist(f,f.eq(f.call("jKind","rows"),abi.ARRAY),"blame")
        insist(f,f.ne(size(f,"rows"),0),"blame")
        with indices(f,size(f,"rows"),field):
            insist(f,f.ne(f.call("jGet","states",at(f,"rows",field)),0),"blame")
    f.wr(PREVIOUS,get(f,"point","after"))
    f.ret(0)
    return f.done()


def edges():
    f = Fn("svEdges",("edges","after","destinations","blockStates","incoming","blame"))
    active, stop = f.new("edges"),f.new("exitBlock")
    f.branch(f.ne(size(f,"edges"),0),active,stop)
    f.label(active)
    f.set("sent",f.call("jObj"))
    with indices(f,size(f,"edges")):
        f.set("edge",at(f,"edges","i"))
        f.set("to",get(f,"edge","target"))
        f.set("state",get(f,"edge","state"))
        insist(f,f.ne(f.call("svContains","destinations","to"),0),"blame")
        f.set("dest",f.call("jGet","blockStates","to"))
        insist(f,f.ne("dest",0),"blame")
        insist(f,f.ne(f.call("svContains",get(f,"dest","in"),"state"),0),"blame")
        insist(f,f.ne(f.call("svContains","after","state"),0),"blame")
        f.call("jPut","sent","state",1)
        f.set("fromEdges",f.call("jGet","incoming","to"))
        new, found = f.new("firstEdge"),f.new("target")
        f.branch(f.eq("fromEdges",0),new,found)
        f.label(new)
        f.set("fromEdges",f.call("jObj"))
        f.call("jPut","incoming","to","fromEdges")
        f.label(found)
        f.call("jPut","fromEdges","state",1)
    with indices(f,size(f,"after"),"out"):
        insist(f,f.ne(f.call("jGet","sent",at(f,"after","out")),0),"blame")
    f.label(stop)
    f.ret(0)
    return f.done()


def block():
    f = Fn("svCertBlock",("block","memory","successors","incoming","blame"))
    f.set("blockStates",get(f,"memory","blocks"))
    f.set("states",get(f,"memory","states"))
    f.set("bid",get(f,"block","id"))
    f.set("blockState",f.call("jGet","blockStates","bid"))
    f.wr(PREVIOUS,get(f,"blockState","in"))
    f.set("ops",get(f,"block","operations"))
    with indices(f,size(f,"ops")):
        check(f,"svPoint",at(f,"ops","i"),"states","blockState","blame")
    f.set("term",get(f,"block","terminator"))
    check(f,"svPoint","term","states","blockState","blame")
    end, feasible = f.new("end"),f.new("outgoing")
    f.branch(f.eq("blockState",0),end,feasible)
    f.label(feasible)
    same(f,f.rd(PREVIOUS),get(f,"blockState","out"),"blame")
    f.ret(f.call("svEdges",get(f,get(f,"term","memory"),"edges"),f.rd(PREVIOUS),
                 f.call("jGet","successors","bid"),"blockStates","incoming","blame"))
    f.label(end)
    f.ret(0)
    return f.done()


def closed():
    f = Fn("svIncoming",("blocks","incoming","entry","blame"))
    insist(f,f.ne(f.call("jGet","blocks","entry"),0),"blame")
    with indices(f,size(f,"blocks")):
        f.set("id",f.call("jKey","blocks","i"))
        nonentry, skip = f.new("predecessors"),f.new("nextBlock")
        f.branch(f.ne(f.call("jEqual","id","entry"),0),skip,nonentry)
        f.label(nonentry)
        f.set("received",f.call("jGet","incoming","id"))
        f.set("claim",get(f,f.call("jGet","blocks","id"),"in"))
        with indices(f,size(f,"claim"),"input"):
            insist(f,f.ne(f.call("jGet","received",at(f,"claim","input")),0),"blame")
        f.label(skip)
    f.ret(0)
    return f.done()


def certificates():
    f = Fn("svCertificates")
    f.set("functions",get(f,f.rd(abi.CANDIDATE),"functions"))
    with indices(f,size(f,"functions")):
        f.set("fn",at(f,"functions","i"))
        f.set("blame",at(f,f.rd(abi.FNS),"i"))
        f.set("summary",get(f,"fn","memory"))
        check(f,"svStates",get(f,"summary","states"),"blame")
        f.set("incoming",f.call("jObj"))
        f.set("blocks",get(f,"fn","blocks"))
        f.set("succ",get(f,get(f,"fn","flow"),"successors"))
        with indices(f,size(f,"blocks"),"b"):
            check(f,"svCertBlock",at(f,"blocks","b"),"summary","succ","incoming","blame")
        check(f,"svIncoming",get(f,"summary","blocks"),"incoming",get(f,"fn","entry"),"blame")
    f.ret(0)
    return f.done()


def definitions():
    return [contains(),right(),state(),states(),point(),edges(),block(),closed(),certificates()]
